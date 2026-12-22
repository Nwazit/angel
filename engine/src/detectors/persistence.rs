//! PERSISTENCE: something set itself to start again by itself (after a reboot / sign-in / an event).
//! Watched (read-only): Run / RunOnce keys (machine + every signed-in user, 32 + 64 bit, policies),
//! Winlogon Shell / Userinit, AppInit_DLLs, Image File Execution Options "Debugger" hijacks
//! (Sticky-Keys backdoor), SilentProcessExit monitors, services + drivers, Startup folders,
//! scheduled tasks (command, hidden flag) and tasks hidden by removing their security entry.
//! First run: everything is remembered as the baseline and only CRITICAL things are reported.
//! After that every new or changed entry is judged. Nothing is ever removed.

use crate::detectors::reg::{self, HKLM, HKU};
use crate::modules::Ctx;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect;
use angel_core::win;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    RunKey,
    Winlogon,
    AppInit,
    Ifeo,
    SilentExit,
    Service,
    Driver,
    Startup,
    Task,
    HiddenTask,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub kind: Kind,
    /// Where it lives (registry key / folder), for the alert.
    pub place: String,
    /// The entry's own name (value name, service, task path, file).
    pub name: String,
    /// What it runs (expanded).
    pub cmd: String,
    /// The program file behind it.
    pub target: String,
    pub hidden: bool,
}

const RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
];

fn resolve(target: &str) -> String {
    let t = target.trim().trim_matches('"');
    if t.is_empty() || t.contains('\\') {
        return t.to_string();
    }
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    for cand in [format!(r"{win}\System32\{t}"), format!(r"{win}\System32\{t}.exe"), format!(r"{win}\{t}"), format!(r"{win}\{t}.exe")] {
        if Path::new(&cand).exists() {
            return cand;
        }
    }
    t.to_string()
}

fn entry(kind: Kind, place: String, name: String, raw: &str, profile: Option<&str>) -> Entry {
    let cmd = reg::expand(raw.trim(), profile);
    let target = resolve(&reg::normal_path(&detect::command_target(&cmd)));
    Entry { kind, place, name, cmd, target, hidden: false }
}

fn run_keys(out: &mut Vec<Entry>) {
    for k in RUN_KEYS {
        for (root, label, path) in [(HKLM, "HKLM", k.to_string()), (HKLM, "HKLM", k.replacen("Software\\", "Software\\WOW6432Node\\", 1))] {
            if let Some(key) = reg::open(root, &path) {
                for (n, v) in key.values() {
                    let t = v.text();
                    if !t.trim().is_empty() {
                        out.push(entry(Kind::RunKey, format!(r"{label}\{path}"), n, &t, None));
                    }
                }
            }
        }
    }
    for (sid, prof) in reg::user_hives() {
        for k in RUN_KEYS {
            if let Some(key) = reg::open(HKU, &format!(r"{sid}\{k}")) {
                for (n, v) in key.values() {
                    let t = v.text();
                    if !t.trim().is_empty() {
                        out.push(entry(Kind::RunKey, format!(r"HKU\{sid}\{k}"), n, &t, Some(&prof)));
                    }
                }
            }
        }
        let wk = format!(r"{sid}\Software\Microsoft\Windows NT\CurrentVersion\Windows");
        for v in ["Load", "Run"] {
            if let Some(t) = reg::get(HKU, &wk, v).map(|v| v.text()).filter(|t| !t.trim().is_empty()) {
                out.push(entry(Kind::RunKey, format!(r"HKU\{wk}"), v.into(), &t, Some(&prof)));
            }
        }
        let wl = format!(r"{sid}\Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
        if let Some(t) = reg::get(HKU, &wl, "Shell").map(|v| v.text()).filter(|t| !t.trim().is_empty()) {
            out.push(entry(Kind::Winlogon, format!(r"HKU\{wl}"), "Shell".into(), &t, Some(&prof)));
        }
    }
}

fn system_hooks(out: &mut Vec<Entry>) {
    let wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    for v in ["Shell", "Userinit"] {
        if let Some(t) = reg::get(HKLM, wl, v) {
            out.push(entry(Kind::Winlogon, format!(r"HKLM\{wl}"), v.into(), &t.text(), None));
        }
    }
    for w in [r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"] {
        if let Some(t) = reg::get(HKLM, w, "AppInit_DLLs").map(|v| v.text()).filter(|t| !t.trim().is_empty()) {
            out.push(entry(Kind::AppInit, format!(r"HKLM\{w}"), "AppInit_DLLs".into(), &t, None));
        }
    }
    for ifeo in [r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"] {
        if let Some(k) = reg::open(HKLM, ifeo) {
            for exe in k.subkeys() {
                if let Some(t) = k.sub(&exe).and_then(|s| s.get("Debugger")).map(|v| v.text()).filter(|t| !t.trim().is_empty()) {
                    // 64-bit Windows shows the same IFEO key in its 32-bit view too: report it once
                    if out.iter().any(|e| e.kind == Kind::Ifeo && e.name.eq_ignore_ascii_case(&exe) && e.cmd == reg::expand(t.trim(), None)) {
                        continue;
                    }
                    out.push(entry(Kind::Ifeo, format!(r"HKLM\{ifeo}\{exe}"), exe, &t, None));
                }
            }
        }
    }
    let spe = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    if let Some(k) = reg::open(HKLM, spe) {
        for exe in k.subkeys() {
            if let Some(t) = k.sub(&exe).and_then(|s| s.get("MonitorProcess")).map(|v| v.text()).filter(|t| !t.trim().is_empty()) {
                out.push(entry(Kind::SilentExit, format!(r"HKLM\{spe}\{exe}"), exe, &t, None));
            }
        }
    }
}

fn services(out: &mut Vec<Entry>) {
    let base = r"SYSTEM\CurrentControlSet\Services";
    let Some(k) = reg::open(HKLM, base) else { return };
    for name in k.subkeys() {
        let Some(s) = k.sub(&name) else { continue };
        let ty = s.get("Type").and_then(|v| v.num()).unwrap_or(0);
        if ty & 0x80 != 0 {
            continue; // per-user instance (name_1a2b3c): re-created at every sign-in
        }
        let Some(img) = s.get("ImagePath").map(|v| v.text()).filter(|t| !t.trim().is_empty()) else { continue };
        let kind = if ty & 0x3 != 0 { Kind::Driver } else { Kind::Service };
        let dll = s.sub("Parameters").and_then(|p| p.get("ServiceDll")).or_else(|| s.get("ServiceDll")).map(|v| v.text());
        let mut e = entry(kind, format!(r"HKLM\{base}\{name}"), name, &img, None);
        if let Some(d) = dll.filter(|d| !d.trim().is_empty()) {
            let d = reg::normal_path(&reg::expand(&d, None));
            e.cmd = format!("{}  (DLL: {d})", e.cmd);
            e.target = d;
        }
        out.push(e);
    }
}

/// Startup folders: the shared one and every user's.
fn startup_dirs() -> Vec<PathBuf> {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let mut v = vec![PathBuf::from(format!(r"{pd}\Microsoft\Windows\Start Menu\Programs\StartUp"))];
    for p in reg::profiles() {
        v.push(PathBuf::from(format!(r"{p}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")));
    }
    v
}

/// A shortcut's target, read crudely from its bytes (no COM in a service).
fn lnk_target(path: &Path) -> Option<String> {
    let b = std::fs::read(path).ok()?;
    let exts = [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".com", ".dll", ".jse", ".vbe", ".wsf"];
    // ANSI strings
    let ascii: String = b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '\n' }).collect();
    // UTF-16 strings
    let words: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let utf16: String = words.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as u8 as char } else { '\n' }).collect();
    for s in ascii.split('\n').chain(utf16.split('\n')) {
        let l = s.to_ascii_lowercase();
        if s.len() > 6 && s.as_bytes().get(1) == Some(&b':') && exts.iter().any(|e| l.ends_with(e)) {
            return Some(s.to_string());
        }
    }
    None
}

fn startup(out: &mut Vec<Entry>) {
    for d in startup_dirs() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for f in rd.flatten() {
            let p = f.path();
            let name = f.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") || p.is_dir() {
                continue;
            }
            let full = p.to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            let mut e = Entry { kind: Kind::Startup, place: d.to_string_lossy().to_string(), name, cmd: full.clone(), target: full.clone(), hidden: false };
            if lower.ends_with(".lnk") {
                if let Some(t) = lnk_target(&p) {
                    e.cmd = format!("{full} -> {t}");
                    e.target = t;
                }
            }
            if let Ok(m) = f.metadata() {
                // a changed file counts as changed
                e.cmd = format!("{} [{} bytes]", e.cmd, m.len());
            }
            out.push(e);
        }
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn tag<'a>(s: &'a str, t: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{t}>"), format!("</{t}>"));
    let mut v = vec![];
    let mut rest = s;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        v.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    v
}

/// One scheduled task file -> (command line, hidden).
pub fn parse_task(bytes: &[u8]) -> Option<(String, bool)> {
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        String::from_utf16_lossy(&bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}').to_string()
    };
    let hidden = tag(&text, "Hidden").iter().any(|h| h.trim().eq_ignore_ascii_case("true"));
    let mut cmds = vec![];
    for ex in tag(&text, "Exec") {
        let c = tag(ex, "Command").first().map(|c| xml_unescape(c.trim())).unwrap_or_default();
        if c.is_empty() {
            continue;
        }
        let a = tag(ex, "Arguments").first().map(|a| xml_unescape(a.trim())).unwrap_or_default();
        let c = if c.contains(' ') && !c.starts_with('"') { format!("\"{c}\"") } else { c };
        cmds.push(if a.is_empty() { c } else { format!("{c} {a}") });
    }
    (!cmds.is_empty()).then(|| (cmds.join(" && "), hidden))
}

pub type TaskCache = HashMap<PathBuf, (SystemTime, u64, Option<(String, bool)>)>;

fn tasks(out: &mut Vec<Entry>, cache: &mut TaskCache) {
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let root = PathBuf::from(format!(r"{win}\System32\Tasks"));
    let mut stack = vec![root.clone()];
    let mut alive = std::collections::HashSet::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for f in rd.flatten() {
            let p = f.path();
            let Ok(m) = f.metadata() else { continue };
            if m.is_dir() {
                stack.push(p);
                continue;
            }
            let mt = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            alive.insert(p.clone());
            let parsed = match cache.get(&p) {
                Some((t, n, v)) if *t == mt && *n == m.len() => v.clone(),
                _ => {
                    let v = std::fs::read(&p).ok().and_then(|b| parse_task(&b));
                    cache.insert(p.clone(), (mt, m.len(), v.clone()));
                    v
                }
            };
            if let Some((cmd, hidden)) = parsed {
                let name = p.strip_prefix(&root).map(|r| format!("\\{}", r.to_string_lossy())).unwrap_or_else(|_| p.to_string_lossy().to_string());
                let mut e = entry(Kind::Task, root.to_string_lossy().to_string(), name, &cmd, None);
                e.hidden = hidden;
                out.push(e);
            }
        }
    }
    cache.retain(|p, _| alive.contains(p));
}

/// Tasks whose "SD" (security descriptor) value was deleted: invisible to Task Scheduler and schtasks.
fn hidden_tasks(out: &mut Vec<Entry>) {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
    let Some(root) = reg::open(HKLM, base) else { return };
    let mut stack: Vec<String> = root.subkeys();
    let mut guard = 0;
    while let Some(rel) = stack.pop() {
        guard += 1;
        if guard > 20_000 {
            break;
        }
        let Some(k) = root.sub(&rel) else { continue };
        for s in k.subkeys() {
            stack.push(format!(r"{rel}\{s}"));
        }
        if k.has("Id") && !k.has("SD") {
            out.push(Entry { kind: Kind::HiddenTask, place: format!(r"HKLM\{base}"), name: format!("\\{rel}"), cmd: format!("hidden:{rel}"), target: String::new(), hidden: true });
        }
    }
}

pub fn collect(cache: &mut TaskCache) -> BTreeMap<String, Entry> {
    let mut v = vec![];
    run_keys(&mut v);
    system_hooks(&mut v);
    services(&mut v);
    startup(&mut v);
    tasks(&mut v, cache);
    hidden_tasks(&mut v);
    v.into_iter().map(|e| (format!("{:?}|{}|{}", e.kind, e.place, e.name).to_lowercase(), e)).collect()
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(n).collect::<String>())
    }
}

const STICKY: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];

/// Why an ordinary entry (sign-in, startup, service, driver, task) is suspicious: (critical?, reasons).
pub fn reasons(e: &Entry, exists: bool, trusted: bool) -> (bool, Vec<String>) {
    let tname = win::file_name(&e.target);
    let (mut crit, mut r) = if e.kind == Kind::Startup && !e.target.to_ascii_lowercase().ends_with(".exe") && e.target == e.cmd.split(" [").next().unwrap_or("") {
        // a script / document dropped straight into the Startup folder
        let mut r = vec![];
        let mut crit = false;
        if let Ok(body) = std::fs::read(&e.target) {
            let t = String::from_utf8_lossy(&body[..body.len().min(65536)]).to_string();
            for line in t.lines() {
                if let Some((c, why)) = detect::script_risk(line.trim()) {
                    crit |= c;
                    r.extend(why.into_iter().map(String::from));
                }
            }
        }
        let ext = tname.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if ["bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "ps1", "hta", "scr", "com", "pif"].contains(&ext.as_str()) {
            r.insert(0, format!("a .{ext} script runs at every sign-in"));
        }
        r.dedup();
        (crit, r)
    } else {
        let (c, mut r) = detect::autostart_reasons(&e.cmd, &e.target, exists, trusted);
        if e.kind == Kind::Startup {
            // the Startup folder itself is in AppData: only judge where the target lives
            r.retain(|x| !(x.contains("AppData") && e.target.to_ascii_lowercase().contains(r"\start menu\programs\startup")));
        }
        (c, r)
    };
    if e.kind == Kind::Task && e.hidden && !r.is_empty() {
        r.push("the task is marked HIDDEN".into());
    }
    if e.kind == Kind::Driver && !trusted && exists {
        crit = true; // unsigned kernel driver
    }
    (crit, r)
}

/// Judge an entry: None = quiet.
pub fn judge(e: &Entry, changed: bool) -> Option<Alert> {
    let exists = !e.target.is_empty() && Path::new(&e.target).exists();
    let tname = win::file_name(&e.target);
    let what = if changed { "changed" } else { "added" };
    let (sev, headline, mut why) = match e.kind {
        Kind::Ifeo => {
            let exe = e.name.to_ascii_lowercase();
            let mut w = vec![format!("Opening {} now starts '{}' instead (Image File Execution Options 'Debugger').", e.name, clip(&e.cmd, 120))];
            if STICKY.contains(&exe.as_str()) {
                w.push("This is the Sticky-Keys backdoor: anyone at the sign-in screen can open a SYSTEM command prompt without a password.".into());
            }
            (Severity::Critical, format!("{} was hijacked: it now starts {}", e.name, tname), w)
        }
        Kind::SilentExit => (Severity::Critical, format!("Hidden launcher: when {} closes, {} starts", e.name, tname), vec!["A SilentProcessExit monitor was set: a stealthy way malware restarts itself.".into()]),
        Kind::Winlogon => {
            let l = e.cmd.trim().trim_end_matches(',').to_ascii_lowercase();
            let default = match e.name.as_str() {
                "Shell" => l == "explorer.exe" || l.ends_with(r"\explorer.exe"),
                _ => l.ends_with(r"system32\userinit.exe"),
            };
            if default {
                return None;
            }
            (Severity::Critical, format!("Windows sign-in was changed: {} now also starts {}", e.name, tname), vec![format!("Winlogon {} = '{}'. Every sign-in runs this.", e.name, clip(&e.cmd, 160))])
        }
        Kind::AppInit => (Severity::Critical, format!("Every program now loads a DLL: {tname}"), vec![format!("AppInit_DLLs = '{}': this DLL is injected into every program that starts.", clip(&e.cmd, 160))]),
        Kind::HiddenTask => (Severity::Critical, format!("Hidden scheduled task: {}", e.name), vec!["Its security entry (SD) was deleted, so Task Scheduler and schtasks no longer show it. Malware (Tarrask) does exactly this.".into()]),
        _ => {
            let trusted = exists && win::signature(&e.target).trusted(&e.target);
            let (crit, r) = reasons(e, exists, trusted);
            let sev = if crit {
                Severity::Critical
            } else if !r.is_empty() {
                Severity::High
            } else if matches!(e.kind, Kind::RunKey | Kind::Startup) {
                Severity::Medium
            } else {
                return None; // a signed program in Program Files / Windows registering a service or task
            };
            let head = match e.kind {
                Kind::RunKey => format!("Autostart {what}: '{}' runs {} at sign-in", e.name, tname),
                Kind::Service => format!("Service {what}: '{}' runs {}", e.name, tname),
                Kind::Driver => format!("Driver {what}: '{}' loads {}", e.name, tname),
                Kind::Startup => format!("File {what} to the Startup folder: {}", e.name),
                _ => format!("Scheduled task {what}: {} runs {}", e.name, tname),
            };
            (sev, head, r)
        }
    };
    let mut d = format!("Where: {}. Runs: {}. ", e.place, clip(&e.cmd, 300));
    if !why.is_empty() {
        why.dedup();
        d += &format!("Why it matters: {}. ", why.join("; "));
    }
    d += "If you did not install this, something set itself to start again by itself. ANGEL did not remove it.";
    let mut a = Alert::new(Category::Persistence, sev, headline).detail(d).evidence("Where it is set", format!("{}\n{}", e.place, e.name)).evidence(angel_core::report::COMMAND, e.cmd.clone());
    // where the owner can look at it himself
    a.inspect = match e.kind {
        Kind::Task => Some("tasks".into()),
        Kind::Service => Some("services".into()),
        Kind::HiddenTask => Some(format!(r"reg:{}{}", e.place, e.name)), // invisible in Task Scheduler
        Kind::Startup => None, // OPEN FOLDER shows it
        Kind::RunKey | Kind::Winlogon | Kind::AppInit | Kind::Ifeo | Kind::SilentExit | Kind::Driver => Some(format!("reg:{}", e.place)),
    };
    if !e.target.is_empty() {
        a = a.path(e.target.clone()).process(tname.clone());
        if exists {
            let info = win::program_info(&e.target);
            a.signer = Some(info.signer);
            a.sha256 = info.sha256;
        }
    }
    Some(a)
}

fn own_dir() -> String {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_ascii_lowercase())).unwrap_or_default()
}

pub fn run(ctx: &Ctx) {
    let file = ctx.data_dir().map(|d| d.join("persist.json"));
    let mut base: HashMap<String, String> = file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut first = base.is_empty();
    let mut cache = TaskCache::new();
    let me = own_dir();
    loop {
        let cur = collect(&mut cache);
        let mut dirty = false;
        for (k, e) in &cur {
            if ctx.stopping() {
                return;
            }
            let prev = base.get(k);
            if prev == Some(&e.cmd) {
                continue;
            }
            let changed = prev.is_some();
            base.insert(k.clone(), e.cmd.clone());
            dirty = true;
            if !me.is_empty() && (e.target.to_ascii_lowercase().starts_with(&me) || e.name.to_ascii_lowercase().starts_with(r"\angel\")) {
                continue; // ANGEL's own service / watchdog
            }
            // first run: a program under Windows / Program Files (admin-only folders) with a plain
            // command line can not be critical, so skip its signature check (keeps the first scan light)
            let simple = matches!(e.kind, Kind::RunKey | Kind::Service | Kind::Driver | Kind::Task | Kind::Startup)
                && detect::protected_location(&e.target)
                && !detect::fake_system_name(&e.target)
                && detect::script_risk(&e.cmd).is_none();
            if first && simple {
                continue;
            }
            if let Some(mut a) = judge(e, changed) {
                if first {
                    a.detail = format!("Already set up before ANGEL started watching. {}", a.detail);
                }
                if !first || a.severity == Severity::Critical {
                    ctx.report(a);
                }
            }
        }
        let before = base.len();
        base.retain(|k, _| cur.contains_key(k)); // removed entries: a re-add is reported again
        dirty |= base.len() != before;
        if dirty {
            if let (Some(p), Ok(b)) = (&file, serde_json::to_vec(&base)) {
                let _ = angel_core::write_atomic(p, &b);
            }
        }
        first = false;
        if !ctx.wait(Duration::from_secs(15)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_files_are_read() {
        let x = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Settings><Hidden>true</Hidden></Settings><Actions Context=\"Author\"><Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc AAAA</Arguments></Exec></Actions></Task>";
        let mut b = vec![0xFF, 0xFE];
        for w in x.encode_utf16() {
            b.extend(w.to_le_bytes());
        }
        let (cmd, hidden) = parse_task(&b).unwrap();
        assert!(hidden);
        assert_eq!(cmd, "powershell.exe -w hidden -enc AAAA");
        let y = "<Task><Actions><Exec><Command>C:\\Program Files\\App\\a.exe</Command></Exec></Actions></Task>";
        assert_eq!(parse_task(y.as_bytes()).unwrap().0, "\"C:\\Program Files\\App\\a.exe\"");
        assert!(parse_task(b"<Task><Actions><ComHandler><ClassId>x</ClassId></ComHandler></Actions></Task>").is_none());
    }

    #[test]
    fn this_pc_is_readable_and_mostly_quiet() {
        let mut c = TaskCache::new();
        let all = collect(&mut c);
        assert!(all.values().any(|e| e.kind == Kind::Service), "services seen");
        assert!(all.values().any(|e| e.kind == Kind::Task), "tasks seen");
        let crit: Vec<String> = all.values().filter_map(|e| judge(e, false)).filter(|a| a.severity == Severity::Critical).map(|a| a.headline).collect();
        eprintln!("critical on this PC: {crit:#?}");
        eprintln!("entries: {}", all.len());
    }

    #[test]
    fn hijacks_are_critical() {
        let ifeo = Entry { kind: Kind::Ifeo, place: "x".into(), name: "sethc.exe".into(), cmd: "cmd.exe".into(), target: r"C:\Windows\System32\cmd.exe".into(), hidden: false };
        let a = judge(&ifeo, false).unwrap();
        assert_eq!(a.severity, Severity::Critical);
        assert!(a.detail.contains("Sticky-Keys"));
        let shell = Entry { kind: Kind::Winlogon, place: "x".into(), name: "Shell".into(), cmd: "explorer.exe".into(), target: String::new(), hidden: false };
        assert!(judge(&shell, false).is_none());
        let bad = Entry { cmd: r"explorer.exe, C:\Users\a\AppData\x.exe".into(), ..shell };
        assert_eq!(judge(&bad, true).unwrap().severity, Severity::Critical);
        let run = entry(Kind::RunKey, "HKCU".into(), "Updater".into(), "powershell.exe -w hidden -enc AAAA", None);
        assert_eq!(judge(&run, false).unwrap().severity, Severity::Critical);
    }
}
