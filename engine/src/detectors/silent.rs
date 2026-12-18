//! SILENT SCRIPTS: script hosts started hidden / encoded / downloading code
//! (PowerShell -w hidden -enc, IEX downloads, mshta javascript:, regsvr32 /i:http, certutil -urlcache,
//! wscript running a script from Temp ...) and Office / PDF readers starting a shell (macro malware).
//! Each new process is looked at once (snapshot every 0.7 s). Nothing is stopped.

use crate::detectors::etw;
use crate::detectors::procs::{self, Proc};
use crate::detectors::reg;
use crate::modules::Ctx;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect;
use angel_core::win;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const DOC_APPS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "hwp.exe", "wordpad.exe"];
const WATCH: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe", "forfiles.exe"];

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(n).collect::<String>())
    }
}

/// Judge one new process. None = quiet.
pub fn judge(name: &str, cmd: &str, parent: &str) -> Option<(Severity, String, Vec<String>)> {
    let n = name.to_ascii_lowercase();
    let from_doc = DOC_APPS.contains(&parent.to_ascii_lowercase().as_str());
    let risk = detect::script_risk(cmd);
    if risk.is_none() && !from_doc {
        return None;
    }
    let (crit, mut why) = risk.map(|(c, w)| (c, w.into_iter().map(String::from).collect::<Vec<_>>())).unwrap_or((false, vec![]));
    let headline = if from_doc {
        why.insert(0, format!("{parent} (a document) started {n}: the classic macro-malware move"));
        format!("A document opened {n} through {parent}")
    } else if why.iter().any(|w| w.contains("HIDDEN") || w.contains("ENCODED")) {
        format!("Hidden script running: {n}")
    } else {
        format!("Suspicious script running: {n}")
    };
    let sev = if crit || from_doc { Severity::Critical } else { Severity::High };
    Some((sev, headline, why))
}

struct Seen {
    recent: HashMap<String, Instant>, // same command line: one alert per 10 min
}

fn handle(ctx: &Ctx, seen: &mut Seen, pid: u32, ppid: u32, name: &str, cmd: &str, parent: &str) {
    if !WATCH.contains(&name.to_ascii_lowercase().as_str()) {
        return;
    }
    let Some((sev, head, why)) = judge(name, cmd, parent) else { return };
    let key = cmd.to_ascii_lowercase();
    if seen.recent.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
        return;
    }
    seen.recent.retain(|_, t| t.elapsed() < Duration::from_secs(600));
    seen.recent.insert(key, Instant::now());
    let ppath = win::process_path(ppid).unwrap_or_else(|| if parent.is_empty() { format!("pid {ppid}") } else { parent.to_string() });
    let mut al = Alert::new(Category::SilentScript, sev, head).detail(format!(
        "Command: {}. Started by: {} (pid {}). Why it matters: {}. Malware uses this to run code you never see. ANGEL did not stop it.",
        clip(cmd, 400),
        ppath,
        ppid,
        why.join("; ")
    ));
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let path = win::process_path(pid).or_else(|| {
        // already gone: the script hosts live in System32
        let p = format!(r"{sys}\System32\{name}");
        std::path::Path::new(&p).exists().then_some(p)
    });
    al = match path {
        Some(path) => al.program(&win::program_info(&path), pid),
        None => al.process(name.to_string()).pid(pid),
    };
    ctx.report(al);
}

pub fn run(ctx: &Ctx) {
    let mut seen = Seen { recent: HashMap::new() };
    // live kernel events: every start with its command line, even 50 ms processes
    if let Some((_watch, rx)) = etw::start() {
        let mut names: HashMap<u32, String> = procs::snapshot().into_values().map(|p| (p.pid, p.name)).collect();
        loop {
            match rx.recv_timeout(Duration::from_millis(300)) {
                Ok(s) => {
                    let parent = names.get(&s.ppid).cloned().or_else(|| win::process_path(s.ppid).map(|p| win::file_name(&p))).unwrap_or_default();
                    // the kernel keeps only 15 characters of the name: take the real one when possible
                    let name = if s.image.len() >= 14 { win::process_path(s.pid).map(|p| win::file_name(&p)).unwrap_or(s.image.clone()) } else { s.image.clone() };
                    if names.len() > 50_000 {
                        names = procs::snapshot().into_values().map(|p| (p.pid, p.name)).collect();
                    }
                    names.insert(s.pid, name.clone());
                    handle(ctx, &mut seen, s.pid, s.ppid, &name, &s.cmd, &parent);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break, // session stopped by someone: fall back to polling
            }
            if ctx.stopping() {
                return;
            }
        }
    }
    // fallback: snapshot every 0.7 s (misses processes that live less than that)
    let mut prev: HashMap<u32, Proc> = procs::snapshot();
    loop {
        if !ctx.wait(Duration::from_millis(700)) {
            return;
        }
        let cur = procs::snapshot();
        for p in cur.values() {
            if prev.contains_key(&p.pid) || !WATCH.contains(&p.name.to_ascii_lowercase().as_str()) {
                continue;
            }
            let Some(cmd) = reg::command_line(p.pid) else { continue };
            let parent = cur.get(&p.ppid).or_else(|| prev.get(&p.ppid)).map(|q| q.name.clone()).unwrap_or_default();
            handle(ctx, &mut seen, p.pid, p.ppid, &p.name, &cmd, &parent);
        }
        prev = cur;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_and_document_scripts() {
        let (s, h, _) = judge("powershell.exe", "powershell -w hidden -enc UwB0AGEA", "explorer.exe").unwrap();
        assert_eq!(s, Severity::Critical);
        assert!(h.contains("Hidden"));
        assert_eq!(judge("cmd.exe", "cmd /c echo hi", "WINWORD.EXE").unwrap().0, Severity::Critical);
        assert!(judge("powershell.exe", "powershell -NoProfile -Command Get-Date", "explorer.exe").is_none());
        assert!(judge("cmd.exe", "cmd.exe /c dir", "explorer.exe").is_none());
    }
}
