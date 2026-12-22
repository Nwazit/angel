//! Detection modules. Each one runs on its own thread while its switch is ON.
//! A module that crashes is caught (it never takes the engine down) and restarted after a pause.

use crate::engine::Shared;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::config::Config;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

/// What a module gets: a way to report, and its stop flag.
#[derive(Clone)]
pub struct Ctx {
    shared: Weak<Shared>,
    stop: Arc<AtomicBool>,
    key: &'static str,
}

/// How long a module waits between looks at normal speed. None = live (Windows tells it at once).
pub fn base_interval(key: &str) -> Option<Duration> {
    match key {
        "ports" => Some(Duration::from_secs(4)),
        "browser_debug" => Some(Duration::from_secs(1)),
        "remote_desktop" => Some(Duration::from_secs(2)),
        "persistence" => Some(Duration::from_secs(15)),
        "accounts" => Some(Duration::from_secs(10)),
        "extensions" => Some(Duration::from_secs(20)),
        "dns_proxy" => Some(Duration::from_secs(5)),
        "network" => Some(Duration::from_secs(3)),
        "updates" => Some(Duration::from_secs(30)),      // check for a newer ANGEL (test pace; real is slower)
        _ => None,                                       // silent_exec: live kernel events
    }
}

/// frequency 0 fast = x0.5, 1 normal, 2 light = x3
pub fn scaled(base: Duration, freq: u8) -> Duration {
    match freq {
        0 => base / 2,
        2 => base * 3,
        _ => base,
    }
}

/// Scan load -> priority of the checking threads: light = only when the PC is idle.
fn apply_load(load: u8) {
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_IDLE, THREAD_PRIORITY_NORMAL};
    let p = match load {
        0 => THREAD_PRIORITY_IDLE,
        2 => THREAD_PRIORITY_NORMAL,
        _ => THREAD_PRIORITY_BELOW_NORMAL,
    };
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), p);
    }
}

impl Ctx {
    /// Wait between two looks, at the speed the owner chose for this module (and its scan load).
    /// Returns false when stopping.
    pub fn wait(&self, base: Duration) -> bool {
        let (freq, load) = self.shared.upgrade().map(|s| {
            let c = s.config();
            (c.freq(self.key), c.load)
        }).unwrap_or((1, 1));
        apply_load(load);
        self.sleep(scaled(base, freq))
    }

    pub fn report(&self, a: Alert) {
        if let Some(s) = self.shared.upgrade() {
            s.emit(a);
        }
    }
    /// The engine's shared state, when it is still alive (used by the update checker).
    pub fn shared(&self) -> Option<std::sync::Arc<crate::engine::Shared>> {
        self.shared.upgrade()
    }
    /// ANGEL's locked data folder (detectors keep small memory files here).
    pub fn data_dir(&self) -> Option<std::path::PathBuf> {
        self.shared.upgrade().map(|s| s.opts.data.clone())
    }
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
    /// Sleep in small steps so a switch-off is obeyed fast. Returns false when stopping.
    pub fn sleep(&self, d: Duration) -> bool {
        let step = Duration::from_millis(100);
        let mut left = d;
        while left > Duration::ZERO {
            if self.stopping() {
                return false;
            }
            let s = left.min(step);
            std::thread::sleep(s);
            left = left.saturating_sub(s);
        }
        !self.stopping()
    }
}

/// A detector. `run` loops until `ctx.stopping()`.
pub type RunFn = fn(&Ctx);

fn registry() -> HashMap<&'static str, RunFn> {
    // detectors are added here as they are built
    let mut m: HashMap<&'static str, RunFn> = HashMap::new();
    m.insert("ports", crate::detectors::ports::run);
    m.insert("remote_desktop", crate::detectors::remote::run);
    m.insert("persistence", crate::detectors::persistence::run);
    m.insert("accounts", crate::detectors::accounts::run);
    m.insert("silent_exec", crate::detectors::silent::run);
    m.insert("extensions", crate::detectors::extensions::run);
    m.insert("wallet_files", crate::detectors::stores::run_wallets);
    m.insert("tokens", crate::detectors::stores::run_tokens);
    m.insert("browser_debug", crate::detectors::cdp::run);
    m.insert("dns_proxy", crate::detectors::dns::run);
    m.insert("network", crate::detectors::netwatch::run);
    m.insert("updates", crate::detectors::updates::run);
    // the clipboard lives in the user's session: the tray app watches it and reports here
    // (Request::Report); this thread only keeps the switch alive
    m.insert("clipboard", crate::detectors::idle);
    m
}

/// Memory of what a detector already reported (so a reboot does not repeat old alerts).
pub struct Seen {
    path: Option<std::path::PathBuf>,
    set: std::collections::HashSet<String>,
}

impl Seen {
    pub fn load(ctx: &Ctx, name: &str) -> Seen {
        let path = ctx.data_dir().map(|d| d.join(format!("seen-{name}.json")));
        let set = path.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Seen { path, set }
    }
    /// true = first time (and remembered now)
    pub fn first(&mut self, key: &str) -> bool {
        let k = key.to_lowercase();
        if self.set.contains(&k) {
            return false;
        }
        if self.set.len() > 20_000 {
            self.set.clear();
        }
        self.set.insert(k);
        if let Some(p) = &self.path {
            if let Ok(b) = serde_json::to_vec(&self.set) {
                let _ = angel_core::write_atomic(p, &b);
            }
        }
        true
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

pub struct Manager {
    built: HashMap<&'static str, RunFn>,
    running: HashMap<&'static str, Running>,
}

impl Manager {
    pub fn new() -> Self {
        Manager { built: registry(), running: HashMap::new() }
    }

    pub fn is_built(&self, key: &str) -> bool {
        self.built.contains_key(key)
    }

    /// Start the modules that are ON, stop the ones that are OFF.
    pub fn apply(&mut self, cfg: &Config, shared: &Arc<Shared>) {
        let keys: Vec<&'static str> = self.built.keys().copied().collect();
        for key in keys {
            let want = cfg.enabled(key);
            let is = self.running.get(key).map(|r| !r.handle.is_finished()).unwrap_or(false);
            if want && !is {
                let f = self.built[key];
                let stop = Arc::new(AtomicBool::new(false));
                let ctx = Ctx { shared: Arc::downgrade(shared), stop: stop.clone(), key };
                let handle = std::thread::Builder::new()
                    .name(format!("mod-{key}"))
                    .spawn(move || supervise(key, f, ctx))
                    .expect("spawn module");
                self.running.insert(key, Running { stop, handle });
            } else if !want && is {
                if let Some(r) = self.running.remove(key) {
                    r.stop.store(true, Ordering::SeqCst);
                    let _ = r.handle.join();
                }
            }
        }
    }

    pub fn stop_all(&mut self) {
        for (_, r) in self.running.drain() {
            r.stop.store(true, Ordering::SeqCst);
            let _ = r.handle.join();
        }
    }
}

fn supervise(key: &'static str, f: RunFn, ctx: Ctx) {
    let mut crashes = 0u32;
    while !ctx.stopping() {
        let c = ctx.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&c)));
        if ctx.stopping() {
            break;
        }
        crashes += 1;
        let why = match r {
            Err(p) => p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into()),
            Ok(()) => "stopped by itself".into(),
        };
        ctx.report(
            Alert::new(Category::AgentTamper, Severity::Medium, format!("ANGEL module '{key}' crashed and is restarting"))
                .detail(format!("Reason: {why}. Crash #{crashes}.")),
        );
        let wait = Duration::from_secs((5u64 << crashes.min(6)).min(300));
        if !ctx.sleep(wait) {
            break;
        }
    }
}
