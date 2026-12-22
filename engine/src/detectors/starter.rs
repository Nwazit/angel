//! WHICH APP is behind a script session, WHY it runs and WHAT it runs, in plain words.
//! Many sessions outlive the program that started them, so the starters are written down the moment a
//! session begins (`Origins`) and kept across an ANGEL restart. Names and paths only, never commands.

use crate::detectors::silent::Node;
use angel_core::{detect, win};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Script sessions the page lists. Only silent.rs WATCH is judged for alerts.
pub fn is_session(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let n = n.trim_end_matches(".exe");
    matches!(n, "powershell" | "pwsh" | "powershell_ise" | "cmd" | "wscript" | "cscript" | "mshta" | "bash" | "sh" | "node" | "deno" | "bun" | "py" | "pyw" | "ruby" | "perl" | "php" | "wsl")
        || n.strip_prefix("python").is_some_and(|r| r.trim_start_matches('w').chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Tools that only pass a command on: the app is whoever stands behind them.
fn passes_on(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    is_session(name) || detect::attacker_tool(name) || matches!(n.trim_end_matches(".exe"), "conhost" | "openconsole" | "timeout" | "nohup" | "env" | "winpty" | "winpty-agent" | "git" | "uv" | "uvx" | "make" | "xargs" | "sudo" | "start" | "chcp")
}

fn windows_part(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "svchost.exe" | "services.exe" | "sihost.exe" | "wininit.exe" | "winlogon.exe" | "userinit.exe" | "taskeng.exe" | "taskhostw.exe" | "wmiprvse.exe" | "smss.exe" | "csrss.exe" | "runtimebroker.exe" | "dllhost.exe")
}

/// The app behind a session.
#[derive(Clone, Debug, PartialEq)]
pub enum App {
    Program(Node),
    /// opened by hand: desktop, Start menu, Explorer
    You(Node),
    Windows(Node),
    Unknown,
}

/// `chain`: the parent first. `real` = is this pass-on tool the genuine one (a fake cmd.exe is itself the app).
pub fn app_of(chain: &[Node], real: impl Fn(&Node) -> bool) -> App {
    for n in chain {
        if passes_on(&n.name) && real(n) {
            continue;
        }
        let genuine = n.path.as_deref().is_none_or(detect::protected_location);
        return if n.name.eq_ignore_ascii_case("explorer.exe") && genuine {
            App::You(n.clone())
        } else if windows_part(&n.name) && genuine {
            App::Windows(n.clone())
        } else {
            App::Program(n.clone())
        };
    }
    App::Unknown
}

pub fn genuine(n: &Node) -> bool {
    n.path.as_deref().is_none_or(|p| detect::protected_location(p) || win::signature_cached(p).trusted(p))
}

/// The words for the page: (app name, picture file, why it runs).
pub fn describe(app: &App) -> (String, Option<String>, String) {
    match app {
        App::Program(n) => {
            let trusted = n.path.as_deref().is_some_and(|p| win::signature_cached(p).trusted(p));
            // a program chooses its own display name: only believed when the signature is real
            let name = n.path.as_deref().filter(|_| trusted).and_then(win::product_name).unwrap_or_else(|| n.name.clone());
            let claude = n.path.as_deref().is_some_and(|p| matches!(win::signature_cached(p), win::Sig::Valid(s) if s == "Anthropic, PBC"));
            let why = if claude { "Claude ran it while working for you".into() } else { format!("{name} started it") };
            let name = if trusted || n.path.is_none() { name } else { format!("{name} (not signed)") };
            (name, n.path.clone(), why)
        }
        App::You(n) => ("You".into(), n.path.clone().or_else(|| Some(r"C:\Windows\explorer.exe".into())), "Opened from the desktop, the Start menu or at sign-in".into()),
        App::Windows(n) => {
            let (name, why) = match n.name.to_ascii_lowercase().as_str() {
                "wmiprvse.exe" => ("Windows WMI", "Another program asked Windows (WMI) to start it"),
                "svchost.exe" | "taskeng.exe" | "taskhostw.exe" => ("Windows", "A scheduled task or a Windows service started it"),
                "services.exe" => ("Windows", "It runs as a Windows service"),
                _ => ("Windows", "Windows itself started it"),
            };
            (name.into(), Some(r"C:\Windows\System32\taskschd.msc".into()), why.into())
        }
        App::Unknown => ("Starter closed".into(), None, "The program that started it closed before ANGEL was watching".into()),
    }
}

/// Split a command line at spaces, "quoted parts" stay together.
fn words(cmd: &str) -> Vec<String> {
    let (mut v, mut cur, mut q, mut any) = (vec![], String::new(), false, false);
    for c in cmd.chars() {
        match c {
            '"' => {
                q = !q;
                any = true;
            }
            c if c.is_whitespace() && !q => {
                if any || !cur.is_empty() {
                    v.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        v.push(cur);
    }
    v
}

/// The script file a command runs, as written there.
pub fn script_file(cmd: &str) -> Option<String> {
    const EXT: &[&str] = &[".py", ".pyw", ".ps1", ".js", ".mjs", ".cjs", ".ts", ".cmd", ".bat", ".sh", ".vbs", ".vbe", ".wsf", ".hta", ".rb", ".pl", ".php"];
    for w in words(cmd).into_iter().skip(1) {
        let l = w.to_lowercase();
        // "bash -c '...'", "python -c ...": what follows is code, not a file
        if matches!(l.as_str(), "-c" | "-command" | "-e" | "-encodedcommand" | "-enc") {
            return None;
        }
        if EXT.iter().any(|e| l.ends_with(e)) {
            return Some(w);
        }
        // cmd /c "x.cmd args"
        if let Some(i) = l.split_whitespace().next().filter(|f| l.contains(' ') && EXT.iter().any(|e| f.ends_with(e))) {
            return Some(w.trim_start()[..i.len()].to_string());
        }
    }
    None
}

/// What the session runs, in a few words.
pub fn what(name: &str, cmd: &str, encoded: bool) -> String {
    if encoded {
        return "an encoded command (ANGEL read it)".into();
    }
    if let Some(f) = script_file(cmd) {
        return f.rsplit(['\\', '/']).next().unwrap_or(&f).to_string();
    }
    let w = words(cmd);
    let has = |k: &[&str]| w.iter().skip(1).any(|x| k.contains(&x.to_lowercase().as_str()));
    let n = name.to_ascii_lowercase();
    if n.starts_with("py") {
        if let Some(i) = w.iter().position(|x| x == "-m") {
            return format!("the module {}", w.get(i + 1).map(String::as_str).unwrap_or("?"));
        }
        if has(&["-"]) {
            return "code handed to it directly".into();
        }
    }
    if w.len() <= 1 {
        "an open window waiting for commands".into()
    } else if has(&["-c", "-command", "/c", "/k", "-e", "-lc"]) || n.starts_with("cmd") {
        "a command".into()
    } else {
        "a session with options only".into()
    }
}

/// The command without the program's own path in front: what the row shows.
pub fn short(cmd: &str) -> String {
    let c = cmd.trim();
    let rest = match c.strip_prefix('"') {
        Some(r) => r.split_once('"').map(|x| x.1),
        None => c.split_once(char::is_whitespace).map(|x| x.1),
    };
    rest.map(str::trim).filter(|r| !r.is_empty()).unwrap_or(c).to_string()
}

/// Claude wraps each shell command in setup text: the real command behind it.
pub fn inner(cmd: &str) -> Option<String> {
    let at = cmd.find("eval '").filter(|_| cmd.contains("shell-snapshots"))?;
    let t = cmd[at + 6..].replace("\\\"", "\"").replace("'\"'\"'", "\u{1}");
    let t = t.split('\'').next().unwrap_or(&t).replace('\u{1}', "'");
    Some(t.trim().to_string()).filter(|t| !t.is_empty())
}

/// A Claude shell that gets its command privately: Windows does not show it in the command line.
pub fn private_shell(cmd: &str) -> bool {
    cmd.contains("__CLAUDE_MARK_PATH") || cmd.contains("CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT")
}

/// The starter is gone and was never seen. What the session itself still tells: (name, picture, why).
/// `claude` = the path of a running, really signed Claude.
pub fn guess(cmd: &str, claude: Option<&str>) -> Option<(String, Option<String>, String)> {
    let w = words(cmd);
    // cmd /C "C:\...\program.exe": it only holds that program open
    if let Some(p) = w.iter().skip(1).find(|x| x.to_lowercase().ends_with(".exe") && x.contains('\\') && Path::new(x.as_str()).is_file()) {
        let name = Some(p).filter(|p| win::signature_cached(p).trusted(p)).and_then(|p| win::product_name(p)).unwrap_or_else(|| win::file_name(p));
        return Some((name, Some(p.clone()), "Its starter already closed. It only runs this program".into()));
    }
    let f = script_file(cmd)?.replace('/', "\\");
    let l = f.to_lowercase();
    if l.contains("\\temp\\claude\\") || l.contains("\\.claude\\") {
        return Some(("Claude, most likely".into(), claude.map(String::from), "Its starter already closed, but the script is in Claude's own folder".into()));
    }
    // the project folder the script lives in
    const PLAIN: &[&str] = &["tools", "tool", "bin", "src", "scripts", "script", "build", "dist", "server", "app", "lib", "main"];
    let dir = Path::new(&f).parent().filter(|d| d.is_absolute())?;
    let d = dir.ancestors().find(|d| d.file_name().is_some_and(|n| !PLAIN.contains(&n.to_string_lossy().to_lowercase().as_str())))?;
    let name = d.file_name()?.to_string_lossy().to_string();
    Some((name.clone(), Some(d.to_string_lossy().to_string()), format!("Its starter already closed. The script is in the folder \"{name}\"")))
}

/// Who started each running session, written down when it began: pid -> (birth, parent first).
#[derive(Default, Serialize, Deserialize)]
pub struct Origins {
    map: HashMap<u32, (u64, Vec<Node>)>,
    #[serde(skip)]
    changed: bool,
}

impl Origins {
    pub fn load(data: &Path) -> Origins {
        std::fs::read(data.join("starters.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    /// Forget the ended ones, then save if something changed.
    pub fn save(&mut self, data: &Path) {
        if !std::mem::take(&mut self.changed) {
            return;
        }
        self.map.retain(|pid, (born, _)| win::process_started(*pid) == Some(*born));
        let _ = angel_core::write_atomic(&data.join("starters.json"), &serde_json::to_vec(self).unwrap_or_default());
    }
    pub fn note(&mut self, pid: u32, born: u64, chain: Vec<Node>) {
        let old = self.map.get(&pid).filter(|o| o.0 == born).map_or(0, |o| o.1.len());
        if chain.len() > old {
            self.map.insert(pid, (born, chain));
            self.changed = true;
        }
    }
    /// The chain read from Windows now, completed with what was written down when things started.
    pub fn complete(&self, pid: u32, now: Vec<Node>, born: impl Fn(u32) -> Option<u64>) -> Vec<Node> {
        let saved = |p: u32| self.map.get(&p).filter(|o| born(p) == Some(o.0)).map(|o| &o.1);
        let mut best = now.clone();
        if let Some(o) = saved(pid).filter(|o| o.len() > best.len()) {
            best = o.clone();
        }
        for (i, n) in now.iter().enumerate() {
            if let Some(o) = saved(n.pid).filter(|o| i + 1 + o.len() > best.len()) {
                best = now[..=i].iter().chain(o.iter()).cloned().collect();
            }
        }
        best.truncate(16);
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(pid: u32, name: &str, path: &str) -> Node {
        Node { pid, ppid: 0, name: name.into(), path: (!path.is_empty()).then(|| path.to_string()) }
    }

    #[test]
    fn the_app_behind_the_shells() {
        let claude = n(9, "claude.exe", r"C:\Program Files\WindowsApps\Claude\claude.exe");
        let ch = vec![n(1, "bash.exe", r"C:\Program Files\Git\bin\bash.exe"), n(2, "timeout.exe", ""), claude.clone(), n(3, "sihost.exe", "")];
        assert_eq!(app_of(&ch, |_| true), App::Program(claude));
        // a fake shell is not skipped: it IS the app
        let fake = n(1, "cmd.exe", r"C:\Users\a\AppData\Local\Temp\cmd.exe");
        assert_eq!(app_of(&[fake.clone(), n(2, "explorer.exe", r"C:\Windows\explorer.exe")], |x| x.pid != 1), App::Program(fake));
        assert!(matches!(app_of(&[n(2, "explorer.exe", r"C:\Windows\explorer.exe")], |_| true), App::You(_)));
        // a fake explorer is not "you", a fake svchost is not Windows
        assert!(matches!(app_of(&[n(2, "explorer.exe", r"C:\Users\a\explorer.exe")], |_| true), App::Program(_)));
        assert!(matches!(app_of(&[n(2, "svchost.exe", r"C:\Users\a\svchost.exe")], |_| true), App::Program(_)));
        assert!(matches!(app_of(&[n(2, "svchost.exe", r"C:\Windows\System32\svchost.exe")], |_| true), App::Windows(_)));
        assert_eq!(app_of(&[n(1, "nohup.exe", "")], |_| true), App::Unknown);
    }

    #[test]
    fn sessions_and_what_they_run() {
        for s in ["python.exe", "pythonw.exe", "python3.12.exe", "py.exe", "pwsh.exe", "node.exe"] {
            assert!(is_session(s), "{s}");
        }
        assert!(!is_session("pythonware.exe") && !is_session("chrome.exe"));
        assert_eq!(what("python.exe", r#""C:\Py\python.exe" -X faulthandler -u "E:\My Tools\build 2.py" 6"#, false), "build 2.py");
        assert_eq!(what("python.exe", "python -m http.server", false), "the module http.server");
        assert_eq!(what("python.exe", "python -", false), "code handed to it directly");
        assert_eq!(what("cmd.exe", r"cmd /c C:\Work\next.cmd", false), "next.cmd");
        assert_eq!(what("cmd.exe", r#"cmd /c "C:\Work\next.cmd 1""#, false), "next.cmd");
        assert_eq!(what("bash.exe", r#"bash -c "python a.py""#, false), "a command");
        assert_eq!(what("pwsh.exe", "pwsh.exe", false), "an open window waiting for commands");
        assert_eq!(short(r#""C:\Py\python.exe" a.py 6"#), "a.py 6");
        assert_eq!(short("cmd.exe"), "cmd.exe");
        let wrapped = r#""C:\Git\bash.exe" -c "source /c/U/.claude/shell-snapshots/s.sh 2>/dev/null || true && { eval 'cd \"/e/My App\"; echo '\"'\"'hi'\"'\"' | cat' < /dev/null; }""#;
        assert_eq!(inner(wrapped).as_deref(), Some(r#"cd "/e/My App"; echo 'hi' | cat"#));
        assert_eq!(inner("bash -c \"eval 'x'\""), None);
        let g = guess(r#"pythonw.exe "E:\Music\Vocal Rack AI\tools\app.pyw""#, None).unwrap();
        assert_eq!((g.0.as_str(), g.1.as_deref()), ("Vocal Rack AI", Some(r"E:\Music\Vocal Rack AI")));
        assert!(guess("python -u et.py 0 1", None).is_none());
    }

    #[test]
    fn a_starter_that_closed_is_remembered() {
        let mut o = Origins::default();
        o.note(50, 7, vec![n(40, "bash.exe", ""), n(9, "claude.exe", "")]);
        let born = |p: u32| (p == 50).then_some(7u64);
        // its parents are gone now
        assert_eq!(o.complete(50, vec![], born).last().unwrap().name, "claude.exe");
        // a child of it: child > 50 > bash > claude
        let c = o.complete(60, vec![n(50, "python.exe", "")], born);
        assert_eq!(c.iter().map(|x| x.pid).collect::<Vec<_>>(), [50, 40, 9]);
        // the number was reused by another process: nothing is claimed
        assert!(o.complete(50, vec![], |_| Some(8)).is_empty());
    }
}
