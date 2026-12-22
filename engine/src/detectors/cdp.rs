//! BROWSER DEBUG PORT / DevTools (CDP) token theft.
//!
//! A browser started with `--remote-debugging-port` opens a DevTools door on 127.0.0.1. Anything
//! running on this PC can then connect to that port and read EVERY logged-in session, cookie and
//! saved password live, straight out of the running browser — no file is ever touched, so the
//! wallet/token FILE watch (stores.rs) and the backdoor-PORT watch (ports.rs, which skips loopback)
//! both stay silent. This is exactly how modern info-stealers get past Chrome's app-bound cookie
//! encryption. ANGEL watches two things here, and NEVER blocks anything:
//!   A. the door itself — a browser listening on a loopback port (its DevTools port is open);
//!   B. the theft — any NON-browser program connected to that loopback DevTools port (it is reading
//!      the browser right now).
//!
//! Normal browser automation (Puppeteer, Playwright, headless Chrome) drives the browser over a
//! `--remote-debugging-pipe` (an anonymous pipe), NOT a TCP port, so it never appears here. A TCP
//! DevTools port is almost always a human or an attacker who asked for `--remote-debugging-port`.

use crate::detectors::net::{self, ESTABLISHED};
use crate::detectors::ownprofile;
use crate::detectors::procs;
use crate::detectors::reg;
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::win;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Browsers (and the browser's own helper/webview): they own the DevTools port, and connecting to
/// it is their own job — never a theft.
const BROWSERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe", "firefox.exe",
    "msedgewebview2.exe", "chrome_proxy.exe", "browser.exe", "yandex.exe", "chromium.exe", "thorium.exe",
    "angel-engine.exe", "angel-ui.exe",
];

pub fn is_browser(procs: &HashMap<u32, procs::Proc>, pid: u32) -> bool {
    procs.get(&pid).map(|p| BROWSERS.contains(&p.name.to_ascii_lowercase().as_str())).unwrap_or(false)
}

fn loopback(ip: IpAddr) -> bool {
    ip.is_loopback()
}

/// Re-alert each fresh theft (not once-ever), but collapse the same client+port inside a short
/// burst so one connection is not reported on every poll. Returns the running count, or None.
fn again(hits: &mut HashMap<String, (u32, Instant)>, key: &str, window: Duration) -> Option<u32> {
    let now = Instant::now();
    if hits.len() > 10_000 {
        hits.clear();
    }
    match hits.get_mut(key) {
        Some((_, t)) if t.elapsed() < window => {
            *t = now;
            None
        }
        Some((n, t)) => {
            *n += 1;
            *t = now;
            Some(*n)
        }
        None => {
            hits.insert(key.to_string(), (1, now));
            Some(1)
        }
    }
}

fn repeat_tag(n: u32) -> String {
    if n <= 1 {
        return String::new();
    }
    let ord = match n % 100 {
        11..=13 => "th",
        _ => match n % 10 {
            2 => "nd",
            3 => "rd",
            _ => "th",
        },
    };
    format!(" (again — {n}{ord} time)")
}

/// Pull the `--remote-debugging-port=N` value out of a browser command line, if present.
fn debug_flag_port(cmd: &str) -> Option<u16> {
    let l = cmd.to_ascii_lowercase();
    let i = l.find("--remote-debugging-port")?;
    let rest = &l[i + "--remote-debugging-port".len()..];
    let rest = rest.trim_start_matches(['=', ' ', '"']);
    let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

fn has_debug_flag(cmd: &str) -> bool {
    let l = cmd.to_ascii_lowercase();
    l.contains("--remote-debugging-port") || l.contains("--remote-debugging-pipe")
}

pub fn run(ctx: &Ctx) {
    // the "door is open" warning is once-ever per (browser, port); the live-theft warning re-fires.
    let mut seen = Seen::load(ctx, "cdp");
    let mut thefts: HashMap<String, (u32, Instant)> = HashMap::new();
    loop {
        scan(ctx, &mut seen, &mut thefts);
        // poll fast: a theft connection can be short-lived, and this is only a couple of syscalls.
        if !ctx.wait(Duration::from_millis(1000)) {
            return;
        }
    }
}

/// A. the open DevTools doors: loopback TCP ports a browser is listening on -> its pid.
pub fn open_doors(listeners: &[net::Conn], procs: &HashMap<u32, procs::Proc>) -> HashMap<u16, u32> {
    let mut doors = HashMap::new();
    for c in listeners {
        if loopback(c.local) && is_browser(procs, c.pid) {
            doors.entry(c.lport).or_insert(c.pid);
        }
    }
    doors
}

/// B. is this socket a foreign (non-browser) program connected to one of the doors? = live theft.
pub fn is_cdp_client(c: &net::Conn, doors: &HashMap<u16, u32>, procs: &HashMap<u32, procs::Proc>) -> bool {
    c.state == ESTABLISHED && loopback(c.remote) && doors.contains_key(&c.rport) && !is_browser(procs, c.pid)
}

fn scan(ctx: &Ctx, seen: &mut Seen, thefts: &mut HashMap<String, (u32, Instant)>) {
    let procs = procs::snapshot();

    // ---- A. find the open DevTools doors: loopback TCP ports owned by a browser ----
    // port -> (browser pid, browser exe path)
    let ports = open_doors(&net::tcp(true), &procs);
    let mut doors: HashMap<u16, (u32, String)> = HashMap::new();
    for (port, pid) in ports {
        // an app's own empty browser in Temp holds none of the owner's logins: looked at again every
        // time, so the door counts the moment older login files are found in that profile
        if ownprofile::empty_browser(pid) {
            continue;
        }
        if let Some(path) = win::process_path(pid) {
            doors.insert(port, (pid, path));
        }
    }

    for (port, (pid, path)) in &doors {
        let cmd = reg::command_line(*pid).unwrap_or_default();
        // enrich only; a browser has no business listening on a loopback port otherwise.
        let how = if has_debug_flag(&cmd) {
            match debug_flag_port(&cmd) {
                Some(p) => format!("It was started with --remote-debugging-port={p}."),
                None => "It was started with a --remote-debugging flag.".into(),
            }
        } else {
            "A browser does not normally open a local port like this.".into()
        };
        let key = format!("door|{}|{port}", path.to_ascii_lowercase());
        if !seen.first(&key) {
            continue;
        }
        let info = win::program_info(path);
        let headline = format!("{} is running with its debug door OPEN on port {port}", info.name);
        let detail = format!(
            "{} is listening on 127.0.0.1:{port} (its DevTools / remote-debugging port). {how} While this is open, ANY program on this PC can read every site you are logged into, your cookies, and your saved passwords straight out of the browser — no file is touched and no password is asked. Close every window of this browser (or stop whatever launched it this way). ANGEL did not change anything.",
            info.name
        );
        ctx.report(Alert::new(Category::TokenTheft, Severity::High, headline).detail(detail).program(&info, *pid).path(path.clone()));
    }

    if doors.is_empty() {
        return; // no open door -> nothing can be stolen this way
    }

    // ---- B. find the theft in progress: a NON-browser connected to one of those doors ----
    let ports: HashMap<u16, u32> = doors.iter().map(|(p, (pid, _))| (*p, *pid)).collect();
    for c in net::tcp(false) {
        if !is_cdp_client(&c, &ports, &procs) {
            continue;
        }
        let port = c.rport;
        let (_bpid, bpath) = &doors[&port];
        let bname = win::file_name(bpath);
        let path = win::process_path(c.pid);
        let cname = path.as_deref().map(win::file_name).or_else(|| procs.get(&c.pid).map(|p| p.name.clone())).unwrap_or_else(|| format!("pid {}", c.pid));
        let key = format!("theft|{}|{port}", path.clone().unwrap_or_else(|| cname.clone()).to_ascii_lowercase());
        let Some(n) = again(thefts, &key, Duration::from_secs(20)) else { continue };
        let headline = format!("TOKEN THEFT: {cname} is reading your {bname} logins through its debug port{}", repeat_tag(n));
        let detail = format!(
            "{cname} (pid {}) is connected to 127.0.0.1:{port}, the DevTools / remote-debugging port of {bname}. Through it a program reads every logged-in session, cookie and saved password live from the running browser — the exact move info-stealers use to skip the password prompt. If you did not start a browser-automation tool on purpose, treat this as theft: close the browser, then check the program below. ANGEL did not block it.",
            c.pid
        );
        let mut al = Alert::new(Category::TokenTheft, Severity::Critical, headline).detail(detail);
        al = match &path {
            Some(p) => al.program(&win::program_info(p), c.pid),
            None => al.process(cname).pid(c.pid),
        };
        ctx.report(al);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_debug_port() {
        assert_eq!(debug_flag_port("chrome.exe --remote-debugging-port=9222 --foo"), Some(9222));
        assert_eq!(debug_flag_port("\"C:\\chrome.exe\" --remote-debugging-port 9333"), Some(9333));
        assert_eq!(debug_flag_port("chrome.exe --user-data-dir=x"), None);
        assert!(has_debug_flag("chrome --remote-debugging-pipe"));
        assert!(!has_debug_flag("chrome --headless"));
    }

    #[test]
    fn browser_names() {
        let mut m = std::collections::HashMap::new();
        m.insert(10u32, procs::Proc { pid: 10, ppid: 1, name: "chrome.exe".into() });
        m.insert(20u32, procs::Proc { pid: 20, ppid: 1, name: "powershell.exe".into() });
        assert!(is_browser(&m, 10));
        assert!(!is_browser(&m, 20));
        assert!(!is_browser(&m, 999)); // unknown pid
    }

    fn conn(local: &str, lport: u16, remote: &str, rport: u16, state: u32, pid: u32) -> net::Conn {
        net::Conn { local: local.parse().unwrap(), lport, remote: remote.parse().unwrap(), rport, state, pid, udp: false }
    }

    #[test]
    fn catches_the_debug_door_and_the_theft() {
        let mut procs = std::collections::HashMap::new();
        procs.insert(100u32, super::procs::Proc { pid: 100, ppid: 1, name: "chrome.exe".into() });     // the browser, debug door open
        procs.insert(200u32, super::procs::Proc { pid: 200, ppid: 1, name: "powershell.exe".into() }); // the attacker
        procs.insert(300u32, super::procs::Proc { pid: 300, ppid: 1, name: "firefox.exe".into() });     // an unrelated browser

        // chrome is LISTENING on 127.0.0.1:9222 -> that is an open door
        let listeners = vec![
            conn("127.0.0.1", 9222, "0.0.0.0", 0, 0, 100),
            conn("0.0.0.0", 443, "0.0.0.0", 0, 0, 999), // a normal public listener, not loopback -> ignored
        ];
        let doors = open_doors(&listeners, &procs);
        assert_eq!(doors.get(&9222), Some(&100));
        assert_eq!(doors.len(), 1, "only the loopback browser port is a door");

        // powershell is connected to 127.0.0.1:9222 -> theft; chrome's own end is NOT theft
        let attacker = conn("127.0.0.1", 55000, "127.0.0.1", 9222, ESTABLISHED, 200);
        let browser_end = conn("127.0.0.1", 9222, "127.0.0.1", 55000, ESTABLISHED, 100);
        let unrelated = conn("127.0.0.1", 55001, "127.0.0.1", 8080, ESTABLISHED, 200); // not a door port
        assert!(is_cdp_client(&attacker, &doors, &procs), "powershell on the debug port = theft");
        assert!(!is_cdp_client(&browser_end, &doors, &procs), "the browser's own socket is not theft");
        assert!(!is_cdp_client(&unrelated, &doors, &procs), "a connection to a non-door port is ignored");
    }

    #[test]
    fn repeat_tag_ordinals() {
        assert_eq!(repeat_tag(1), "");
        assert_eq!(repeat_tag(2), " (again — 2nd time)");
        assert_eq!(repeat_tag(3), " (again — 3rd time)");
        assert_eq!(repeat_tag(11), " (again — 11th time)");
    }
}
