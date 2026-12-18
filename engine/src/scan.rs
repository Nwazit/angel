//! Scan on demand (the owner presses "Quick scan" or "Deep scan" in the app).
//! It only LOOKS: nothing is deleted, moved, quarantined or stopped. Findings are signed into the log,
//! listed in the app, and one summary alert pops up at the end.
//!
//! Quick: autostart places, running programs, the folders malware drops into (Startup, Temp, Downloads,
//!        Desktop, Public, AppData roots). A few seconds.
//! Deep:  every file on every fixed drive (Windows itself excepted, its Temp included), with the
//!        signature of every program outside Program Files / Windows checked. Heavy: minutes.

use crate::detectors::{persistence, procs};
use crate::engine::Shared;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect::{fake_system_name, protected_location, risky_location, script_risk};
use angel_core::win::{self, Sig};
use std::collections::HashSet;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

const MAX_FINDINGS: usize = 500;
const PROGRAM_EXT: &[&str] = &["exe", "scr", "com", "pif", "dll", "cpl", "msi"];
const SCRIPT_EXT: &[&str] = &["ps1", "vbs", "vbe", "js", "jse", "hta", "bat", "cmd", "wsf", "lnk"];
const BAIT_EXT: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "avi", "zip", "rar"];
const SKIP_DIRS: &[&str] = &["node_modules", ".git", "winsxs", "$windows.~bt", "$windows.~ws", "windowsapps", "system volume information"];

struct Scan<'a> {
    sh: &'a Arc<Shared>,
    started: Instant,
    seen: HashSet<String>,
    checked: u64,
    found: Vec<Alert>,
    deep: bool,
    /// Settings toggles that govern what the scan looks for, read once when the scan starts.
    persist_on: bool, // "Persistence": autostart places
    scripts_on: bool, // "Silent scripts": hidden-window programs + dangerous scripts
}

impl Scan<'_> {
    fn stopping(&self) -> bool {
        self.sh.scan_stop.load(Ordering::SeqCst) || self.sh.stop.load(Ordering::SeqCst)
    }

    fn progress(&self, phase: &str, now: &str) {
        let mut s = self.sh.scan.lock().unwrap_or_else(|e| e.into_inner());
        if !phase.is_empty() {
            s.phase = phase.into();
        }
        s.now = now.chars().take(200).collect();
        s.checked = self.checked;
        s.found = self.found.len() as u64;
        s.took_ms = self.started.elapsed().as_millis() as u64;
    }

    fn report(&mut self, a: Alert) {
        let key = format!("{}|{}", a.path.clone().unwrap_or_default(), a.headline).to_lowercase();
        if self.found.len() >= MAX_FINDINGS || !self.seen.insert(key) {
            return;
        }
        let a = a.process("ANGEL scan");
        let stored = self.sh.record_only(a);
        self.found.push(stored.clone());
        self.sh.scan_found.lock().unwrap_or_else(|e| e.into_inner()).push(stored);
    }
}

pub fn run(sh: &Arc<Shared>, deep: bool) {
    sh.scan_stop.store(false, Ordering::SeqCst);
    *sh.scan.lock().unwrap_or_else(|e| e.into_inner()) = angel_core::proto::ScanState {
        running: true,
        deep,
        phase: "Starting".into(),
        started: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        ..Default::default()
    };
    sh.scan_found.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_priority(deep);
    let mut sc = Scan {
        sh,
        started: Instant::now(),
        seen: HashSet::new(),
        checked: 0,
        found: vec![],
        deep,
        persist_on: sh.module_on("persistence"),
        scripts_on: sh.module_on("silent_exec"),
    };

    // a crash inside the scan must never take the engine down
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // the Settings toggles also govern the scan: Persistence off skips autostart places,
        // Silent scripts off skips hidden running programs and dangerous scripts.
        if sc.persist_on {
            autostarts(&mut sc);
        }
        if sc.scripts_on && !sc.stopping() {
            running(&mut sc);
        }
        if !sc.stopping() {
            files(&mut sc);
        }
    }));

    let stopped = sc.stopping() && !sh.stop.load(Ordering::SeqCst);
    let took = sc.started.elapsed();
    {
        let mut s = sh.scan.lock().unwrap_or_else(|e| e.into_inner());
        s.running = false;
        s.phase = if r.is_err() { "Ended early (error)".into() } else if stopped { "Stopped".into() } else { "Done".into() };
        s.now.clear();
        s.checked = sc.checked;
        s.found = sc.found.len() as u64;
        s.took_ms = took.as_millis() as u64;
        s.stopped_by_owner = stopped;
    }
    let kind = if deep { "Deep scan" } else { "Quick scan" };
    let n = sc.found.len();
    let crit = sc.found.iter().filter(|a| a.severity == Severity::Critical).count();
    let secs = took.as_secs_f32();
    let summary = if n == 0 {
        Alert::new(Category::SuspiciousFile, Severity::Medium, format!("{kind}: nothing suspicious found"))
            .detail(format!("{} places and files checked in {secs:.1} s.", sc.checked))
    } else {
        let list: Vec<String> = sc.found.iter().take(6).map(|a| format!("- {}", a.headline)).collect();
        Alert::new(Category::SuspiciousFile, if crit > 0 { Severity::Critical } else { Severity::High }, format!("{kind} found {n} suspicious item{}", if n == 1 { "" } else { "s" }))
            .detail(format!("{} checked in {secs:.1} s. Open ANGEL > Scan to see each one.\n{}", sc.checked, list.join("\n")))
    };
    sh.emit(summary.inspect("angel:scan").process("ANGEL scan"));
}

/// Deep scan uses the PC fully; quick scan stays below your programs.
fn set_priority(deep: bool) {
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL};
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), if deep { THREAD_PRIORITY_NORMAL } else { THREAD_PRIORITY_BELOW_NORMAL });
    }
}

// ---------------------------------------------------------------- 1. autostart places

fn autostarts(sc: &mut Scan) {
    sc.progress("Autostart places", "registry Run keys, services, tasks, Startup folders");
    let mut cache = persistence::TaskCache::new();
    let all = persistence::collect(&mut cache);
    for (_, e) in all {
        if sc.stopping() {
            return;
        }
        sc.checked += 1;
        sc.progress("", &e.name);
        if let Some(a) = persistence::judge(&e, false) {
            // only the clearly bad ones: normal drivers / updater tasks are not worth an alert
            if a.severity == Severity::Critical {
                let mut a = a;
                a.category = Category::SuspiciousFile;
                a.detail = format!("Autostart entry (starts by itself). {}", a.detail);
                sc.report(a);
            }
        }
    }
}

// ---------------------------------------------------------------- 2. running programs

fn running(sc: &mut Scan) {
    sc.progress("Running programs", "");
    let mut done = HashSet::new();
    for p in procs::snapshot().into_values() {
        if sc.stopping() {
            return;
        }
        let Some(path) = win::process_path(p.pid) else { continue };
        if !done.insert(path.to_lowercase()) {
            continue;
        }
        sc.checked += 1;
        sc.progress("", &path);
        let fake = fake_system_name(&path);
        let Some(loc) = risky_location(&path).or(if fake { Some("has a Windows name but is not in Windows") } else { None }) else { continue };
        let sig = win::signature(&path);
        if matches!(sig, Sig::Valid(_)) && !fake {
            continue;
        }
        let why = match &sig {
            Sig::Bad(s) => format!("Its signature is BROKEN ({s})."),
            _ => "It is NOT signed by any publisher.".into(),
        };
        sc.report(
            Alert::new(Category::SuspiciousFile, if fake { Severity::Critical } else { Severity::High }, format!("{} is running unsigned from a risky place", p.name))
                .detail(format!("Running now (PID {}). It {loc}. {why}", p.pid))
                .path(path)
                .pid(p.pid),
        );
    }
}

// ---------------------------------------------------------------- 3. files

fn quick_roots() -> Vec<PathBuf> {
    let mut v = vec![];
    for prof in std::fs::read_dir(r"C:\Users").into_iter().flatten().flatten() {
        let p = prof.path();
        for sub in [
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"AppData\Local\Temp",
            r"Downloads",
            r"Desktop",
            r"AppData\Roaming",
            r"AppData\Local",
        ] {
            let d = p.join(sub);
            if d.is_dir() {
                v.push(d);
            }
        }
    }
    v.push(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"));
    v.push(PathBuf::from(r"C:\Windows\Temp"));
    v.push(PathBuf::from(r"C:\Users\Public"));
    v.push(PathBuf::from(r"C:\ProgramData"));
    v
}

fn deep_roots() -> Vec<PathBuf> {
    let mut v = vec![];
    for letter in b'C'..=b'Z' {
        let root = format!("{}:\\", letter as char);
        let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        // fixed disks only (no USB sticks, DVDs or network drives)
        if unsafe { windows::Win32::Storage::FileSystem::GetDriveTypeW(windows::core::PCWSTR(w.as_ptr())) } == 3 {
            v.push(PathBuf::from(root));
        }
    }
    v
}

fn files(sc: &mut Scan) {
    sc.progress("Files", "");
    let roots = if sc.deep { deep_roots() } else { quick_roots() };
    // quick: a few levels down is where droppers live; deep: everything
    let depth = if sc.deep { 40 } else { 3 };
    let mut visited = HashSet::new();
    for r in roots {
        if sc.stopping() {
            return;
        }
        walk(sc, &r, depth, &mut visited);
    }
}

fn walk(sc: &mut Scan, dir: &Path, depth: u32, visited: &mut HashSet<String>) {
    if sc.stopping() || !visited.insert(dir.to_string_lossy().to_lowercase()) {
        return;
    }
    let low = dir.to_string_lossy().to_lowercase();
    // Windows itself is protected by Windows; its Temp folder is not
    if low.starts_with(r"c:\windows") && !low.starts_with(r"c:\windows\temp") {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    sc.progress("", &dir.to_string_lossy());
    for e in rd.flatten() {
        if sc.stopping() {
            return;
        }
        let Ok(md) = e.metadata() else { continue };
        let attrs = md.file_attributes();
        let path = e.path();
        if md.is_dir() {
            // never follow junctions / links (loops, other drives)
            if attrs & 0x400 != 0 || depth == 0 {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_lowercase();
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(sc, &path, depth - 1, visited);
        } else {
            sc.checked += 1;
            if sc.checked % 200 == 0 {
                sc.progress("", &path.to_string_lossy());
            }
            check_file(sc, &path, attrs, md.len());
        }
    }
}

fn check_file(sc: &mut Scan, path: &Path, attrs: u32, size: u64) {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let parts: Vec<&str> = name.split('.').collect();
    let ext = if parts.len() > 1 { *parts.last().unwrap() } else { "" };
    let program = PROGRAM_EXT.contains(&ext);
    let script = SCRIPT_EXT.contains(&ext);
    if !program && !script {
        return;
    }
    let p = path.to_string_lossy().to_string();
    let lp = p.to_lowercase();
    // Windows' own 'Recent files' shortcuts (photo.png.lnk) are not programs
    if lp.contains(r"\microsoft\windows\recent\") {
        return;
    }
    let in_startup = lp.contains(r"\start menu\programs\startup\");
    let hidden = attrs & 0x2 != 0;

    // invoice.pdf.exe : a program dressed as a document
    let runs = matches!(ext, "exe" | "scr" | "com" | "pif" | "bat" | "cmd" | "js" | "jse" | "vbs" | "vbe" | "hta" | "wsf" | "ps1");
    if parts.len() >= 3 && BAIT_EXT.contains(&parts[parts.len() - 2]) && runs {
        sc.report(
            Alert::new(Category::SuspiciousFile, Severity::Critical, format!("Program disguised as a document: {name}"))
                .detail(format!("The name ends in .{}.{ext}: Windows hides the last part, so it looks like a .{} file but it RUNS as a program when opened.", parts[parts.len() - 2], parts[parts.len() - 2]))
                .path(p),
        );
        return;
    }
    if program && fake_system_name(&p) && !protected_location(&p) {
        // A real Windows binary copied outside C:\Windows - a container image layer
        // (ProgramData\...\Containers\Layers), a driver store or a backup - is still validly signed
        // by Microsoft. Only an UNSIGNED / broken-signature look-alike is a name-squatting fake.
        if !matches!(win::signature(&p), Sig::Valid(_)) {
            sc.report(
                Alert::new(Category::SuspiciousFile, Severity::Critical, format!("Fake Windows program: {name}"))
                    .detail("It uses the name of a Windows system program, but real ones only live in C:\\Windows, and this copy is not signed by Microsoft. Malware does this to look harmless in Task Manager.")
                    .path(p),
            );
        }
        return;
    }
    if script && sc.scripts_on && ext != "lnk" && size < 4 * 1024 * 1024 {
        let in_drop_zone = in_startup || risky_location(&p).is_some();
        // Scripts under Program Files were placed by an installer (admin-write-only), e.g. vcpkg-init.ps1
        // inside Visual Studio - trust them. Scripts in Temp/Downloads/Startup are still flagged.
        let installed = lp.contains(r"\program files\") || lp.contains(r"\program files (x86)\");
        if !installed && (sc.deep || in_drop_zone) {
            if let Some((crit, reasons)) = read_text(path).and_then(|t| content_risk(ext, &t)) {
                sc.report(
                    Alert::new(Category::SuspiciousFile, if crit || in_startup { Severity::Critical } else { Severity::High }, format!("Dangerous script: {name}"))
                        .detail(format!("{}{}", if in_startup { "It starts by itself (Startup folder). " } else { "" }, reasons.join(" ")))
                        .path(p),
                );
                return;
            }
        }
    }
    if program && ext != "dll" && ext != "msi" && !protected_location(&p) {
        // signatures cost time: quick scan only reads the places programs should never start from
        let risky = in_startup || lp.contains(r"\temp\") || lp.contains(r"\users\public\") || hidden;
        if risky || sc.deep && risky_location(&p).is_some() {
            let sig = win::signature(&p);
            // A valid signature means trusted - skip. We no longer flag a program for being UNSIGNED:
            // being unsigned is not itself dangerous. Instead we read what the program DOES and judge
            // by behaviour. An unsigned program that does nothing suspicious is left alone.
            if !matches!(sig, Sig::Valid(_)) {
                if let Some((sev, mut why, chain)) = file_strings(path, 1024 * 1024).as_deref().and_then(program_behavior) {
                    if in_startup {
                        why.insert(0, "It starts by itself (Startup folder).".into());
                    }
                    if let Sig::Bad(s) = &sig {
                        why.push(format!("Its signature is also BROKEN ({s})."));
                    }
                    let head = if chain {
                        format!("Launch-chain program (dropper): {name}")
                    } else {
                        format!("Suspicious program: {name}")
                    };
                    let critical = chain || sev == Severity::Critical || in_startup || hidden;
                    sc.report(
                        Alert::new(Category::SuspiciousFile, if critical { Severity::Critical } else { Severity::High }, head)
                            .detail(why.join(" "))
                            .path(p),
                    );
                }
            }
        }
    }
}

/// Printable strings (ASCII and UTF-16LE runs of 4+ chars) from the first `cap` bytes of a file,
/// lowercased and space-joined - a cheap stand-in for "reading the code" of a compiled program.
fn file_strings(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut b = vec![0u8; cap];
    let n = f.read(&mut b).ok()?;
    b.truncate(n);
    let printable = |c: u8| c.is_ascii_graphic() || c == b' ';
    let mut out = String::with_capacity(n / 2);
    let mut run = String::new();
    let flush = |out: &mut String, run: &mut String| {
        if run.len() >= 4 {
            out.push_str(run);
            out.push(' ');
        }
        run.clear();
    };
    for &c in &b {
        if printable(c) {
            run.push(c as char);
        } else {
            flush(&mut out, &mut run);
        }
    }
    flush(&mut out, &mut run);
    // UTF-16LE: a printable byte followed by a zero byte
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i + 1] == 0 && printable(b[i]) {
            run.push(b[i] as char);
        } else {
            flush(&mut out, &mut run);
        }
        i += 2;
    }
    flush(&mut out, &mut run);
    out.make_ascii_lowercase();
    Some(out)
}

/// What an unsigned program's contents suggest it DOES. More distinct actions = more suspicious; a
/// download + run + persistence combo is a launch chain (dropper). None = nothing suspicious (benign).
fn program_behavior(s: &str) -> Option<(Severity, Vec<String>, bool)> {
    let any = |ks: &[&str]| ks.iter().any(|k| s.contains(k));
    let token = any(&["\\local storage\\leveldb", "login data", "cookies.sqlite", "key4.db", "logins.json", "\\discord", "web data", "\\user data\\default"]);
    let wallet = any(&["wallet.dat", "\\exodus", "\\electrum", "metamask", "keystore"]);
    let account = any(&["net user ", "net1 user ", "localgroup administrators", "new-localuser", "add-localgroupmember"]);
    let remote = any(&["fdenytsconnections", "anydesk", "teamviewer", "rustdesk", "ammyy"]);
    let download = any(&["http://", "https://"]) && any(&["urldownloadtofile", "winhttp", "wininet", "internetopenurl", "downloadfile", "downloadstring", "webclient", "invoke-webrequest"]);
    let execute = any(&["createprocessw", "createprocessa", "shellexecute", "winexec", "start-process", "cmd.exe /c", "powershell"]);
    let persist = any(&["\\currentversion\\run", "schtasks", "\\start menu\\programs\\startup", "currentversion\\runonce", "createservice"]);
    let defender = any(&["amsiscanbuffer", "add-mppreference", "disablerealtimemonitoring", "set-mppreference"]);
    let keylog = any(&["setwindowshookex", "getasynckeystate", "getkeyboardstate"]);
    let mut hits: Vec<String> = vec![];
    if token {
        hits.push("reads browser / Discord token & login stores".into());
    }
    if wallet {
        hits.push("looks for crypto wallet files".into());
    }
    if account {
        hits.push("creates or elevates a user account".into());
    }
    if remote {
        hits.push("enables remote desktop / remote-control tools".into());
    }
    if download {
        hits.push("downloads a file from the internet".into());
    }
    if execute {
        hits.push("launches other programs".into());
    }
    if persist {
        hits.push("sets itself to start automatically".into());
    }
    if defender {
        hits.push("tampers with Defender / the script scanner".into());
    }
    if keylog {
        hits.push("captures keystrokes".into());
    }
    if hits.len() < 2 {
        return None; // unsigned but not doing anything suspicious: leave it alone
    }
    let chain = download && execute && persist;
    let sev = if chain || hits.len() >= 3 { Severity::Critical } else { Severity::High };
    Some((sev, hits, chain))
}

/// Script text (UTF-8 or UTF-16), first 256 KB.
fn read_text(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut b = vec![0u8; 256 * 1024];
    let n = f.read(&mut b).ok()?;
    b.truncate(n);
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let w: Vec<u16> = b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return Some(String::from_utf16_lossy(&w));
    }
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// What is dangerous inside a script file.
fn content_risk(ext: &str, text: &str) -> Option<(bool, Vec<&'static str>)> {
    let l = text.to_ascii_lowercase();
    match ext {
        // a PowerShell file is read as if PowerShell ran it
        "ps1" => script_risk(&format!("powershell {}", l.replace(['\r', '\n'], " "))),
        // batch: every line is a command line
        "bat" | "cmd" => {
            let mut crit = false;
            let mut all: Vec<&'static str> = vec![];
            for line in l.lines() {
                if let Some((c, r)) = script_risk(line.trim().trim_start_matches('@')) {
                    crit |= c;
                    for x in r {
                        if !all.contains(&x) {
                            all.push(x);
                        }
                    }
                }
            }
            if all.is_empty() { None } else { Some((crit, all)) }
        }
        // VBScript / JScript / HTA: download + run, or hidden shell
        _ => {
            let mut r: Vec<&'static str> = vec![];
            let shell = l.contains("wscript.shell") || l.contains("shell.application");
            let net = l.contains("msxml2.xmlhttp") || l.contains("winhttp.winhttprequest") || l.contains("microsoft.xmlhttp") || l.contains("serverxmlhttp");
            let save = l.contains("adodb.stream") || l.contains("savetofile");
            let run = l.contains(".run") || l.contains(".exec") || l.contains("shellexecute");
            let ps = l.contains("powershell");
            if net && save {
                r.push("DOWNLOADS a file and saves it to disk");
            }
            if shell && run {
                r.push("starts other programs through the Windows shell");
            }
            if ps && (l.contains("-enc") || l.contains("hidden")) {
                r.push("starts a hidden / encoded PowerShell");
            }
            if l.contains("fromcharcode") || l.contains("chrw(") && l.matches("chrw(").count() > 20 {
                r.push("builds its code from character codes (obfuscated)");
            }
            let crit = (net && save && run) || (ps && l.contains("-enc"));
            if r.len() >= 2 || crit { Some((crit, r)) } else { None }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_but_harmless_is_not_flagged() {
        // a plain tool: a window title and a greeting, no suspicious actions
        assert!(program_behavior("myapp main window hello world settings about").is_none());
        // a single action alone is not enough
        assert!(program_behavior("createprocessw").is_none());
    }

    #[test]
    fn stacked_actions_and_launch_chain_are_flagged() {
        // two actions -> High
        let (sev, hits, chain) = program_behavior("login data cookies.sqlite setwindowshookex").unwrap();
        assert_eq!(sev, Severity::High);
        assert!(!chain);
        assert_eq!(hits.len(), 2);
        // dropper: download + run + persistence -> Critical launch chain
        let (sev, _h, chain) = program_behavior("https://evil.test winhttp createprocessw schtasks").unwrap();
        assert_eq!(sev, Severity::Critical);
        assert!(chain);
    }

    #[test]
    fn strings_pulls_ascii_and_utf16() {
        // a utf16le "schtasks" (aligned at offset 0) followed by an ascii "net user admin /add"
        let mut bytes = vec![];
        for c in "schtasks".bytes() {
            bytes.push(c);
            bytes.push(0);
        }
        bytes.extend_from_slice(b"net user admin /add");
        let dir = std::env::temp_dir().join(format!("angel-strtest-{}.bin", std::process::id()));
        std::fs::write(&dir, &bytes).unwrap();
        let s = file_strings(&dir, 4096).unwrap();
        std::fs::remove_file(&dir).ok();
        assert!(s.contains("net user admin /add"), "ascii run missing: {s:?}");
        assert!(s.contains("schtasks"), "utf16 run missing: {s:?}");
    }
}
