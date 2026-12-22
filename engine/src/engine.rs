//! The ANGEL engine runtime (same code in service mode and console/test mode).
//! It owns the alert log, the module switches and the owner gate, and serves two local pipes:
//!   <prefix>-events  : alerts pushed to the UI (only the real ANGEL UI may read them)
//!   <prefix>-control : one request per connection (status, login, switches, stop)
//! It never deletes, quarantines or kills anything.

use crate::modules::Manager;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::chain::Chain;
use angel_core::config::{Config, Problem};
use angel_core::gate::{AuthResult, Gate, GateError, Policy};
use angel_core::pipe::{self, Server};
use angel_core::proto::{Event, ModuleState, Request, Response, ScriptEvent, Status, MAX_LINE};
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The engine's own working memory (MB), for the Settings panel.
fn own_memory_mb() -> f32 {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut c = PROCESS_MEMORY_COUNTERS { cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
    unsafe {
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb).is_ok() {
            return c.WorkingSetSize as f32 / 1_048_576.0;
        }
    }
    0.0
}

/// The engine's CPU time so far (kernel + user), seconds.
fn own_cpu_secs() -> f64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let (mut a, mut b, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    unsafe {
        if GetProcessTimes(GetCurrentProcess(), &mut a, &mut b, &mut k, &mut u).is_ok() {
            let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) as f64 / 1e7;
            return t(k) + t(u);
        }
    }
    0.0
}

pub struct Opts {
    pub data: PathBuf,
    pub pipe_prefix: String,
    /// Apply the service DACL to the pipes.
    pub secure_pipes: bool,
    pub policy: Policy,
    /// If set, only this program may read the alert stream (the real ANGEL UI).
    pub ui_path: Option<PathBuf>,
    pub test_hooks: bool,
    /// A marker that says "ANGEL is installed": if it exists but the data folder was wiped, that is reported.
    pub install_marker: Option<PathBuf>,
    /// TEST ONLY: no owner gate - every control request is authorized, no password, no session expiry.
    /// Only the `console --open` test harness sets this; the real installed service never does.
    pub open: bool,
}

pub struct Shared {
    pub opts: Opts,
    pub key: Vec<u8>,
    cfg: Mutex<Config>,
    gate: Mutex<Result<Gate, GateError>>,
    chain: Mutex<Chain>,
    queue: Mutex<VecDeque<Alert>>,
    wake: Condvar,
    pub stop: AtomicBool,
    /// Set when the owner stopped ANGEL with the password (not an attack).
    pub owner_stop: AtomicBool,
    pub uninstall: AtomicBool,
    pub ui_connected: AtomicBool,
    pub ui_last_seen: Mutex<Option<Instant>>,
    started: Instant,
    total: AtomicU64,
    rate: Mutex<HashMap<Category, (Instant, u32, u32)>>,
    lock_alert_at: Mutex<Option<Instant>>,
    pub manager: Mutex<Manager>,
    control_threads: AtomicUsize,
    /// the current / last scan the owner started, and what it found
    pub scan: Mutex<angel_core::proto::ScanState>,
    pub scan_found: Mutex<Vec<Alert>>,
    pub scan_stop: AtomicBool,
    /// The available update + in-app install progress (shown as a card on Home). None = up to date.
    pub update: Mutex<Option<angel_core::proto::UpdateInfo>>,
    /// True while a download is in flight, so a second Install press is ignored.
    pub installing: AtomicBool,
    /// True while a manual "Check for update" is running.
    pub checking: AtomicBool,
    /// When the last update check finished (for "checked N ago").
    pub last_check: Mutex<Option<Instant>>,
    /// The latest script starts with ANGEL's decision (the event-tree page).
    pub scripts: Mutex<VecDeque<ScriptEvent>>,
    /// Who started each running script session, written down when it began.
    pub origins: Mutex<crate::detectors::starter::Origins>,
    /// The per-watcher pages (live and deep), read in the background.
    pub views: crate::inspect::Views,
}

const QUEUE_MAX: usize = 1000;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const RATE_MAX: u32 = 30;

fn load_or_make_key(data: &std::path::Path, marker: Option<&PathBuf>) -> std::io::Result<(Vec<u8>, Option<Alert>)> {
    let p = data.join("secret.key");
    if let Ok(k) = std::fs::read(&p) {
        if k.len() == 32 {
            return Ok((k, None));
        }
    }
    let k: [u8; 32] = rand::random();
    angel_core::write_atomic(&p, &k)?;
    let alert = match marker {
        Some(m) if m.exists() => Some(
            Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's secret key was deleted or replaced")
                .detail("ANGEL is installed but its data folder lost its key. Someone wiped ANGEL's data (log, settings, password) to hide what happened. A new key was made; the old log can no longer be trusted.")
                .path(p.to_string_lossy()),
        ),
        _ => None,
    };
    Ok((k.to_vec(), alert))
}

const SCRIPTS_MAX: usize = 400;

fn load_scripts(data: &std::path::Path) -> VecDeque<ScriptEvent> {
    let text = std::fs::read(data.join("scripts.jsonl")).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
    let mut v: Vec<ScriptEvent> = text.lines().rev().take(SCRIPTS_MAX).filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v.into()
}

/// Does this alert belong to the watcher `topic`?
fn of_topic(a: &Alert, topic: &str) -> bool {
    // both watchers raise TOKEN THEFT; the browser-door one always names the debug door / port
    let door = a.category == Category::TokenTheft && a.headline.contains("debug ");
    match topic {
        "browser_debug" => door,
        "tokens" => a.category == Category::TokenTheft && !door,
        t => a.category.module() == Some(t),
    }
}

/// An alert for a list: its evidence is asked for when it is opened.
fn light(mut a: Alert) -> Alert {
    a.evidence = vec![];
    a
}

impl Shared {
    /// Remember one script start. Plain ones stay in memory only (command lines can hold private
    /// things); the hidden / encoded ones are also kept in a small file.
    pub fn note_script(&self, e: ScriptEvent) {
        let mut q = self.scripts.lock().unwrap_or_else(|e| e.into_inner());
        if e.verdict > 0 {
            use std::io::Write;
            let p = self.opts.data.join("scripts.jsonl");
            if std::fs::metadata(&p).map(|m| m.len() > 1_500_000).unwrap_or(false) {
                let keep: Vec<String> = q.iter().filter(|x| x.verdict > 0).filter_map(|x| serde_json::to_string(x).ok()).collect();
                let _ = angel_core::write_atomic(&p, (keep.join("\n") + "\n").as_bytes());
            }
            if let (Ok(mut f), Ok(l)) = (std::fs::OpenOptions::new().create(true).append(true).open(&p), serde_json::to_string(&e)) {
                let _ = writeln!(f, "{l}");
            }
        }
        if q.len() >= SCRIPTS_MAX {
            // the plain ones make room first
            let i = q.iter().position(|x| x.verdict == 0).unwrap_or(0);
            q.remove(i);
        }
        q.push_back(e);
    }

    pub fn new(opts: Opts) -> std::io::Result<Arc<Shared>> {
        std::fs::create_dir_all(&opts.data)?;
        let (key, key_alert) = load_or_make_key(&opts.data, opts.install_marker.as_ref())?;
        let (chain, findings, kept) = Chain::open(&opts.data, &key)?;
        let cfg_path = opts.data.join("config.json");
        let (cfg, cfg_problem) = Config::load(&cfg_path, &key);
        let gate = Gate::load(&opts.data.join("auth.json"), &key, opts.policy.clone());
        let manager = Manager::new();
        let old_scripts = load_scripts(&opts.data);
        let origins = crate::detectors::starter::Origins::load(&opts.data);
        let sh = Arc::new(Shared {
            opts,
            key,
            cfg: Mutex::new(cfg),
            gate: Mutex::new(gate),
            chain: Mutex::new(chain),
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            owner_stop: AtomicBool::new(false),
            uninstall: AtomicBool::new(false),
            ui_connected: AtomicBool::new(false),
            ui_last_seen: Mutex::new(None),
            started: Instant::now(),
            total: AtomicU64::new(0),
            rate: Mutex::new(HashMap::new()),
            lock_alert_at: Mutex::new(None),
            manager: Mutex::new(manager),
            control_threads: AtomicUsize::new(0),
            scan: Mutex::new(Default::default()),
            scan_found: Mutex::new(vec![]),
            scan_stop: AtomicBool::new(false),
            update: Mutex::new(None),
            installing: AtomicBool::new(false),
            checking: AtomicBool::new(false),
            last_check: Mutex::new(None),
            scripts: Mutex::new(old_scripts),
            origins: Mutex::new(origins),
            views: Default::default(),
        });
        if let Some(a) = key_alert {
            sh.emit(a);
        }
        if !findings.is_empty() {
            let list: Vec<String> = findings.iter().map(|f| f.describe()).collect();
            let mut a = Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's alert log was tampered with")
                .detail(format!("Someone edited ANGEL's log to hide alerts:\n- {}\nThe broken log was kept as evidence (not deleted).", list.join("\n- ")));
            if let Some(k) = kept {
                a = a.path(k.to_string_lossy());
            }
            sh.emit(a);
        }
        if let Some(p) = cfg_problem {
            let what = match p {
                Problem::Corrupt => "is broken",
                Problem::Forged => "was changed by another program (signature mismatch)",
            };
            sh.emit(
                Alert::new(Category::AgentTamper, Severity::Critical, format!("ANGEL's module switches file {what}"))
                    .detail("A program tried to switch ANGEL's detectors off by editing its settings. All modules were turned back ON.")
                    .path(cfg_path.to_string_lossy()),
            );
            let _ = sh.cfg.lock().unwrap_or_else(|e| e.into_inner()).save(&cfg_path, &sh.key);
        }
        if matches!(*sh.gate.lock().unwrap_or_else(|e| e.into_inner()), Err(GateError::Tampered)) {
            sh.emit(
                Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's password file was replaced")
                    .detail("Someone changed ANGEL's password/lock file to take control. Control is LOCKED until you reinstall ANGEL with your own password.")
                    .path(sh.opts.data.join("auth.json").to_string_lossy()),
            );
        }
        sh.check_last_shutdown();
        Ok(sh)
    }

    /// running.flag exists at start = the last run did not end cleanly (killed / stopped without the password).
    fn check_last_shutdown(&self) {
        let run = self.opts.data.join("running.flag");
        let owner = self.opts.data.join("owner_stop.flag");
        let owner_ok = std::fs::read_to_string(&owner).ok().map(|s| s.trim() == self.owner_flag_value()).unwrap_or(false);
        // In test/no-gate mode (--open) the engine is restarted constantly, so don't raise the
        // "stopped without your password" attack alert every launch. Real (gated) installs still do.
        if run.exists() && !owner_ok && !self.opts.open {
            let when = std::fs::read_to_string(&run).unwrap_or_default();
            self.emit(
                Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL was stopped without your password")
                    .detail(format!(
                        "ANGEL's last run (started {}) ended without a clean stop: it was killed, crashed, or the PC lost power. If none of these was you, something shut ANGEL down to work unseen.",
                        when.trim()
                    )),
            );
        }
        let _ = std::fs::remove_file(&owner);
        let _ = angel_core::write_atomic(&run, chrono::Local::now().to_rfc3339().as_bytes());
    }

    fn owner_flag_value(&self) -> String {
        use sha2::{Digest, Sha256};
        // bound to this install's secret key, so a program cannot forge a "clean stop" with a plain file
        let mut h = Sha256::new();
        h.update(&self.key);
        h.update(b"|owner-stop");
        hex::encode(h.finalize())
    }

    /// Clean end of run. `by_owner` = the owner asked with the password; otherwise a normal Windows shutdown.
    pub fn mark_clean_exit(&self, by_owner: bool) {
        if by_owner {
            let _ = angel_core::write_atomic(&self.opts.data.join("owner_stop.flag"), self.owner_flag_value().as_bytes());
        }
        let _ = std::fs::remove_file(self.opts.data.join("running.flag"));
    }

    /// Report a finding: drop it if its module is OFF, rate-limit floods, sign it into the log, queue it for the UI.
    pub fn emit(&self, alert: Alert) {
        if let Some(m) = alert.category.module() {
            if !self.cfg.lock().unwrap_or_else(|e| e.into_inner()).enabled(m) {
                return;
            }
        }
        // flood guard: a program spamming fake alerts must not bury the real one or fill the disk
        let mut summary = None;
        {
            let mut r = self.rate.lock().unwrap_or_else(|e| e.into_inner());
            let e = r.entry(alert.category).or_insert((Instant::now(), 0, 0));
            if e.0.elapsed() > RATE_WINDOW {
                if e.2 > 0 {
                    summary = Some(e.2);
                }
                *e = (Instant::now(), 0, 0);
            }
            e.1 += 1;
            if e.1 > RATE_MAX {
                e.2 += 1;
                return;
            }
        }
        if let Some(n) = summary {
            self.store(Alert::new(Category::AgentTamper, Severity::High, format!("{n} more '{}' alerts were held back (flood)", alert.category.title()))
                .detail("Something produced a flood of alerts in a few seconds, possibly to bury a real one. Check the log."));
        }
        self.store(self.with_evidence(alert));
    }

    /// Write down the command, the event tree and the connections while the process still runs.
    fn with_evidence(&self, mut a: Alert) -> Alert {
        crate::evidence::gather(&mut a, |pid, now| match self.origins.try_lock() {
            Ok(o) => o.complete(pid, now, angel_core::win::process_started),
            Err(_) => now,
        });
        a
    }

    /// Sign a finding into the log without a pop-up (scan results: the owner sees them in the app,
    /// and one summary alert pops up at the end).
    pub fn record_only(&self, alert: Alert) -> Alert {
        let alert = self.with_evidence(alert);
        let a = match self.chain.lock().unwrap_or_else(|e| e.into_inner()).append(alert.clone()) {
            Ok(a) => a,
            Err(_) => alert,
        };
        self.total.fetch_add(1, Ordering::Relaxed);
        a
    }

    /// The newest alerts of the signed log, newest first.
    pub fn history(&self, limit: usize) -> Vec<Alert> {
        self.history_of(limit, |_| true)
    }

    fn history_of(&self, limit: usize, want: impl Fn(&Alert) -> bool) -> Vec<Alert> {
        let path = self.chain.lock().unwrap_or_else(|e| e.into_inner()).path().to_path_buf();
        let Ok(bytes) = std::fs::read(&path) else { return vec![] };
        let text = String::from_utf8_lossy(&bytes);
        text.lines()
            .rev()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| v.get("alert").cloned().and_then(|a| serde_json::from_value::<Alert>(a).ok()))
            .filter(|a| want(a))
            .take(limit)
            .map(light)
            .collect()
    }

    /// One alert of the signed log with its whole evidence.
    fn alert_detail(&self, seq: u64) -> Option<Alert> {
        let path = self.chain.lock().unwrap_or_else(|e| e.into_inner()).path().to_path_buf();
        let bytes = std::fs::read(&path).ok()?;
        let start = format!("{{\"seq\":{seq},");
        let line = bytes.split(|b| *b == b'\n').rev().find(|l| l.starts_with(start.as_bytes()))?;
        let v: serde_json::Value = serde_json::from_slice(line).ok()?;
        serde_json::from_value(v.get("alert")?.clone()).ok()
    }

    fn store(&self, alert: Alert) {
        let stored = match self.chain.lock().unwrap_or_else(|e| e.into_inner()).append(alert.clone()) {
            Ok(a) => a,
            Err(_) => alert, // disk full / locked: still show it
        };
        self.total.fetch_add(1, Ordering::Relaxed);
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= QUEUE_MAX {
            q.pop_front(); // still in the log
        }
        q.push_back(stored);
        self.wake.notify_all();
    }

    pub fn status(&self) -> Status {
        let cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Status {
            version: crate::detectors::updates::current_version(self),
            uptime_secs: self.started.elapsed().as_secs(),
            alerts_total: self.chain.lock().unwrap_or_else(|e| e.into_inner()).seq(),
            ui_connected: self.ui_connected.load(Ordering::Relaxed),
            modules: angel_core::MODULES
                .iter()
                .map(|m| ModuleState {
                    key: m.0.into(),
                    label: m.1.into(),
                    about: m.2.into(),
                    on: cfg.enabled(m.0),
                    built: mgr.is_built(m.0),
                    freq: cfg.freq(m.0),
                    every_ms: crate::modules::base_interval(m.0).map(|b| crate::modules::scaled(b, cfg.freq(m.0)).as_millis() as u64),
                })
                .collect(),
            gate_ready: self.gate.lock().unwrap_or_else(|e| e.into_inner()).is_ok(),
            open: self.opts.open,
            load: cfg.load,
            scan: Some(self.scan.lock().unwrap_or_else(|e| e.into_inner()).clone()).filter(|s| !s.started.is_empty()),
            mem_mb: own_memory_mb(),
            cpu_secs: own_cpu_secs(),
            update: self.update.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            checking: self.checking.load(Ordering::Relaxed),
            checked_secs: self.last_check.lock().unwrap_or_else(|e| e.into_inner()).map(|t| t.elapsed().as_secs()),
        }
    }

    /// Stop without the owner (Windows shutdown / Ctrl+C in console mode).
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        self.wake.notify_all();
    }

    /// Alerts left by the watchdog while the engine was down (e.g. "service was deleted, restored").
    pub fn take_pending(&self) {
        let p = self.opts.data.join("pending_alerts.jsonl");
        if let Ok(s) = std::fs::read_to_string(&p) {
            let _ = std::fs::remove_file(&p);
            for line in s.lines().take(100) {
                if let Ok(a) = serde_json::from_str::<Alert>(line) {
                    self.emit(a);
                }
            }
        }
    }

    pub fn config(&self) -> Config {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Is a module switched on? Used by the scan so a toggle in Settings also governs the scan.
    pub fn module_on(&self, module: &str) -> bool {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).enabled(module)
    }

    fn token_ok(&self, token: &str) -> bool {
        if self.opts.open {
            return true; // test harness: no gate
        }
        match &mut *self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
            Ok(g) => g.token_ok(token, angel_core::now_secs()),
            Err(_) => false,
        }
    }

    /// Handle one control request. `who` = the program that sent it (for alerts).
    pub fn handle(self: &Arc<Self>, req: Request, who: &str) -> Response {
        match req {
            Request::Status => Response::Status(self.status()),
            Request::Auth { password } => {
                let delay = match &*self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
                    Ok(g) => g.attempt_delay(),
                    Err(GateError::NotSetUp) => return Response::Error("ANGEL has no owner password yet (run setup)".into()),
                    Err(_) => return Response::Error("control is locked: ANGEL's password file was tampered with".into()),
                };
                std::thread::sleep(delay);
                let r = match &mut *self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
                    Ok(g) => g.try_auth(&password, angel_core::now_secs()),
                    Err(_) => return Response::Error("gate unavailable".into()),
                };
                match r {
                    AuthResult::Ok { token, expires_in } => Response::AuthOk { token, expires_in },
                    AuthResult::Denied { fails, retry_after } => {
                        self.emit(
                            Alert::new(Category::AgentTamper, Severity::High, format!("Wrong ANGEL control password (try {fails})"))
                                .detail(if retry_after > 0 { format!("Control is now locked for {retry_after} s.") } else { "Someone tried to take control of ANGEL.".into() })
                                .process(who),
                        );
                        Response::AuthDenied { fails, retry_after }
                    }
                    AuthResult::Locked { retry_after } => {
                        let mut last = self.lock_alert_at.lock().unwrap_or_else(|e| e.into_inner());
                        if last.map(|t| t.elapsed() > Duration::from_secs(60)).unwrap_or(true) {
                            *last = Some(Instant::now());
                            drop(last);
                            self.emit(Alert::new(Category::AgentTamper, Severity::High, "Login tries while ANGEL control is locked").process(who));
                        }
                        Response::Locked { retry_after }
                    }
                }
            }
            Request::SetModule { token, module, on } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
                if !cfg.set(&module, on) {
                    return Response::Error(format!("unknown module '{module}'"));
                }
                if let Err(e) = cfg.save(&self.opts.data.join("config.json"), &self.key) {
                    return Response::Error(format!("could not save: {e}"));
                }
                let c = cfg.clone();
                drop(cfg);
                self.manager.lock().unwrap_or_else(|e| e.into_inner()).apply(&c, self);
                Response::Ok
            }
            Request::SetFreq { token, module, level } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
                if !cfg.set_freq(&module, level) {
                    return Response::Error(format!("bad module or speed '{module}' {level}"));
                }
                match cfg.save(&self.opts.data.join("config.json"), &self.key) {
                    Ok(()) => Response::Ok, // modules read it at their next wait
                    Err(e) => Response::Error(format!("could not save: {e}")),
                }
            }
            Request::SetLoad { token, level } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
                if !cfg.set_load(level) {
                    return Response::Error(format!("bad scan load {level}"));
                }
                match cfg.save(&self.opts.data.join("config.json"), &self.key) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(format!("could not save: {e}")),
                }
            }
            Request::History { token, limit } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Alerts(self.history(limit.clamp(1, 2000) as usize))
            }
            Request::AlertDetail { token, seq } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Alerts(self.alert_detail(seq).into_iter().collect())
            }
            Request::Scan { token, deep } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                if self.scan.lock().unwrap_or_else(|e| e.into_inner()).running {
                    return Response::Error("A scan is already running.".into());
                }
                let sh = self.clone();
                let _ = std::thread::Builder::new().name("scan".into()).spawn(move || crate::scan::run(&sh, deep));
                Response::Ok
            }
            Request::ScanStop { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                self.scan_stop.store(true, Ordering::SeqCst);
                Response::Ok
            }
            Request::ScanResults { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Alerts(self.scan_found.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().map(light).collect())
            }
            Request::Inspect { token, topic } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Inspection(crate::inspect::live(self, &topic))
            }
            Request::DeepInspect { token, topic, start } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Inspection(crate::inspect::deep(self, &topic, start))
            }
            Request::TopicHistory { token, topic, limit } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                Response::Alerts(self.history_of(limit.clamp(1, 5000) as usize, |a| of_topic(a, &topic)))
            }
            Request::StartInstall { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                crate::detectors::updates::start_install(self);
                Response::Ok
            }
            Request::CheckUpdate { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                crate::detectors::updates::check_now(self);
                Response::Ok
            }
            Request::TestAlert { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                self.emit(
                    Alert::new(Category::SelfTest, Severity::Medium, "Test alert: ANGEL is watching")
                        .detail("You asked for this test. Real alerts look like this, with the attack type in red at the top.")
                        .path(exe)
                        .pid(std::process::id())
                        .process("angel-engine.exe"),
                );
                Response::Ok
            }
            Request::VerifyLog { token } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                let rep = self.chain.lock().unwrap_or_else(|e| e.into_inner()).verify_now();
                Response::LogReport { records: rep.records, problems: rep.findings.iter().map(|f| f.describe()).collect() }
            }
            Request::Logout { token } => {
                if let Ok(g) = &mut *self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
                    g.logout(&token);
                }
                Response::Ok
            }
            Request::ResetPassword { recovery_key, new_password } => {
                let delay = match &*self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
                    Ok(g) => g.attempt_delay(),
                    Err(GateError::NotSetUp) => return Response::Error("ANGEL has no owner password yet".into()),
                    Err(_) => return Response::Error("control is locked: ANGEL's password file was tampered with".into()),
                };
                std::thread::sleep(delay);
                let r = match &mut *self.gate.lock().unwrap_or_else(|e| e.into_inner()) {
                    Ok(g) => g.reset_password(&recovery_key, &new_password, angel_core::now_secs()),
                    Err(_) => return Response::Error("gate unavailable".into()),
                };
                match r {
                    Err(GateError::WeakPassword) => Response::Error("the new password must be 10 characters or more".into()),
                    Err(_) => Response::Error("could not set the password".into()),
                    Ok(AuthResult::Ok { token, expires_in }) => Response::AuthOk { token, expires_in },
                    Ok(AuthResult::Denied { fails, retry_after }) => {
                        self.emit(Alert::new(Category::AgentTamper, Severity::High, format!("Wrong ANGEL recovery key (try {fails})")).detail("Someone tried to reset ANGEL's password with the wrong recovery key.".to_string()).process(who));
                        Response::AuthDenied { fails, retry_after }
                    }
                    Ok(AuthResult::Locked { retry_after }) => Response::Locked { retry_after },
                }
            }
            Request::Shutdown { token, uninstall, recovery_key: _ } => {
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                // the owner password alone authorizes stop / remove (no recovery key)
                self.owner_stop.store(true, Ordering::SeqCst);
                self.uninstall.store(uninstall, Ordering::SeqCst);
                self.stop.store(true, Ordering::SeqCst);
                self.wake.notify_all();
                Response::Ok
            }
            Request::Report { alert } => {
                // the sender was already checked in serve_control (must be the real ANGEL tray)
                if alert.category != Category::ClipboardHijack {
                    return Response::Error("not accepted".into());
                }
                let mut a = alert;
                a.seq = 0;
                a.time.clear();
                self.emit(a); // the clipboard switch is applied here
                Response::Ok
            }
            Request::Inject { token, alert } => {
                if !self.opts.test_hooks {
                    return Response::Error("not available".into());
                }
                if !self.token_ok(&token) {
                    return Response::NeedAuth;
                }
                self.emit(alert);
                Response::Ok
            }
        }
    }
}

/// Start the pipe servers and modules. Returns when `stop` is set.
pub fn run(sh: Arc<Shared>, on_ready: impl FnOnce()) -> Result<(), String> {
    let ev_name = format!("{}-events", sh.opts.pipe_prefix);
    let ctl_name = format!("{}-control", sh.opts.pipe_prefix);
    let sddl = if sh.opts.secure_pipes { Some(pipe::SDDL_SERVICE) } else { None };
    let ev = Server::new(&ev_name, sddl, 1).map_err(|e| e.to_string())?;
    let ctl = Server::new(&ctl_name, sddl, 4).map_err(|e| e.to_string())?;

    let s1 = sh.clone();
    let t_ev = std::thread::Builder::new().name("events".into()).spawn(move || event_loop(s1, ev)).unwrap();
    let s2 = sh.clone();
    let t_ctl = std::thread::Builder::new().name("control".into()).spawn(move || control_loop(s2, ctl)).unwrap();
    let cfg = sh.config();
    sh.manager.lock().unwrap_or_else(|e| e.into_inner()).apply(&cfg, &sh);
    on_ready();

    let q = sh.queue.lock().unwrap_or_else(|e| e.into_inner());
    let _q = sh.wake.wait_while(q, |_| !sh.stop.load(Ordering::SeqCst)).unwrap_or_else(|e| e.into_inner());
    drop(_q);
    sh.manager.lock().unwrap_or_else(|e| e.into_inner()).stop_all();
    // unblock the pipe threads waiting for a client
    let _ = pipe::connect(&ev_name, 200);
    let _ = pipe::connect(&ctl_name, 200);
    let _ = t_ev.join();
    let _ = t_ctl.join();
    std::thread::sleep(Duration::from_millis(300)); // let the last control answer ("Ok" to a stop) go out
    Ok(())
}

fn same_path(a: &str, b: &std::path::Path) -> bool {
    let canon = |p: &std::path::Path| std::fs::canonicalize(p).map(|c| c.to_string_lossy().to_lowercase()).unwrap_or_else(|_| p.to_string_lossy().to_lowercase());
    canon(std::path::Path::new(a)) == canon(b)
}

fn event_loop(sh: Arc<Shared>, mut srv: Server) {
    let mut first_err = true;
    while !sh.stop.load(Ordering::SeqCst) {
        let f = match srv.accept() {
            Ok(f) => f,
            Err(e) => {
                if first_err {
                    first_err = false;
                    sh.emit(Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's alert channel is blocked")
                        .detail(format!("Another program took ANGEL's pipe name, so pop-ups cannot reach you ({e}). Alerts are still written to the log.")));
                }
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        if sh.stop.load(Ordering::SeqCst) {
            break;
        }
        let (cpid, cimg) = pipe::client_of(&f).unwrap_or((0, None));
        if let Some(want) = &sh.opts.ui_path {
            let ok = cimg.as_deref().map(|i| same_path(i, want)).unwrap_or(false);
            if !ok {
                let mut a = Alert::new(Category::AgentTamper, Severity::Critical, "A stranger program tried to read ANGEL's alerts")
                    .detail("Malware does this to learn what ANGEL has seen. It was refused.")
                    .pid(cpid);
                if let Some(i) = cimg {
                    a = a.path(i);
                }
                drop(f);
                sh.emit(a);
                continue;
            }
        }
        sh.ui_connected.store(true, Ordering::SeqCst);
        *sh.ui_last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        serve_ui(&sh, f);
        sh.ui_connected.store(false, Ordering::SeqCst);
    }
}

fn serve_ui(sh: &Arc<Shared>, mut f: std::fs::File) {
    if pipe::write_json(&mut f, &Event::Hello { version: angel_core::VERSION.into() }).is_err() {
        return;
    }
    loop {
        let next = {
            let q = sh.queue.lock().unwrap_or_else(|e| e.into_inner());
            let (mut q, to) = sh.wake.wait_timeout_while(q, Duration::from_secs(15), |q| q.is_empty() && !sh.stop.load(Ordering::SeqCst)).unwrap_or_else(|e| e.into_inner());
            if sh.stop.load(Ordering::SeqCst) {
                return;
            }
            if to.timed_out() && q.is_empty() {
                None
            } else {
                q.front().cloned().map(|a| {
                    let _ = &mut q;
                    a
                })
            }
        };
        let r = match &next {
            Some(a) => pipe::write_json(&mut f, &Event::Alert(a.clone())),
            None => pipe::write_json(&mut f, &Event::Ping),
        };
        if r.is_err() {
            return; // UI gone; the alert stays queued for the next UI
        }
        *sh.ui_last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        if let Some(a) = next {
            let mut q = sh.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.front().map(|x| x.seq == a.seq).unwrap_or(false) {
                q.pop_front();
            }
        }
    }
}

fn control_loop(sh: Arc<Shared>, mut srv: Server) {
    while !sh.stop.load(Ordering::SeqCst) {
        let f = match srv.accept() {
            Ok(f) => f,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        if sh.stop.load(Ordering::SeqCst) {
            break;
        }
        if sh.control_threads.load(Ordering::SeqCst) >= 8 {
            drop(f); // too many open control connections: refuse
            continue;
        }
        sh.control_threads.fetch_add(1, Ordering::SeqCst);
        let s = sh.clone();
        std::thread::spawn(move || {
            serve_control(&s, f);
            s.control_threads.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Is the pipe client the real ANGEL UI program? (no UI path set = console test mode: allowed)
fn client_is_ui(sh: &Arc<Shared>, info: &Option<(u32, Option<String>)>) -> bool {
    match &sh.opts.ui_path {
        None => true,
        Some(want) => info.as_ref().and_then(|i| i.1.as_deref()).map(|img| same_path(img, want)).unwrap_or(false),
    }
}

fn serve_control(sh: &Arc<Shared>, f: std::fs::File) {
    // a client that connects and never speaks is cut after 2 s (cannot block the control channel):
    // the stuck read is cancelled and the pipe instance disconnected, so its slot frees up
    let done = Arc::new(Mutex::new(false));
    let raw = f.as_raw_handle() as usize;
    let d2 = done.clone();
    let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        let d = d2.lock().unwrap_or_else(|e| e.into_inner());
        if !*d {
            use windows::Win32::System::Threading::{OpenThread, THREAD_TERMINATE};
            unsafe {
                if let Ok(th) = OpenThread(THREAD_TERMINATE, false, tid) {
                    let _ = windows::Win32::System::IO::CancelSynchronousIo(th);
                    let _ = windows::Win32::Foundation::CloseHandle(th);
                }
                let _ = windows::Win32::System::Pipes::DisconnectNamedPipe(windows::Win32::Foundation::HANDLE(raw as _));
            }
        }
    });
    let f_info = pipe::client_of(&f);
    let who = f_info.clone().map(|(p, i)| format!("{} (pid {p})", i.unwrap_or_else(|| "?".into()))).unwrap_or_else(|| "?".into());
    let mut w = match f.try_clone() {
        Ok(w) => w,
        Err(_) => {
            *done.lock().unwrap_or_else(|e| e.into_inner()) = true;
            return;
        }
    };
    let mut rd = BufReader::new(f);
    let line = pipe::read_line(&mut rd, MAX_LINE);
    let resp = match line {
        Ok(l) => match serde_json::from_slice::<Request>(&l) {
            // only the real ANGEL tray may report: a stranger could flood fake alerts to bury a real one
            Ok(Request::Report { .. }) if !client_is_ui(sh, &f_info) => {
                let mut a = Alert::new(Category::AgentTamper, Severity::High, "A stranger program tried to send ANGEL a fake alert")
                    .detail("Only ANGEL's own tray program may report clipboard alerts. The fake report was refused.");
                if let Some((p, img)) = f_info.clone() {
                    a = a.pid(p);
                    if let Some(i) = img {
                        a = a.path(i);
                    }
                }
                sh.emit(a);
                Response::Error("not allowed".into())
            }
            Ok(req) => sh.handle(req, &who),
            Err(_) => Response::Error("bad request".into()),
        },
        Err(pipe::LineError::TooLong) => Response::Error("request too large".into()),
        Err(_) => {
            *done.lock().unwrap_or_else(|e| e.into_inner()) = true;
            return;
        }
    };
    let _ = pipe::write_json(&mut w, &resp);
    let mut d = done.lock().unwrap_or_else(|e| e.into_inner());
    *d = true;
    drop(w);
    drop(rd);
}
