//! The evidence kept with an alert: the exact command, the whole event tree, what the program started and
//! who it talks to. It is written down the moment the alert is made, because the attacker's process is
//! often gone seconds later. Read-only, like everything in ANGEL.
//! Script files are only NAMED here: this service runs as SYSTEM and must never read a file (or a network
//! share) that an attacker's command line points at. The owner's own app reads it when he copies.

use crate::detectors::silent::{self, Node};
use crate::detectors::{net, reg, starter};
use angel_core::alert::Alert;
use angel_core::report::{cut, COMMAND, SCRIPT_FILE};
use angel_core::{detect, win};
use std::collections::HashMap;

/// Windows file time -> local time
fn clock(ft: u64) -> String {
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    chrono::DateTime::from_timestamp(secs, 0).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default()
}

/// One process of the tree: name, id, start time, then its file and its command underneath.
fn node_text(depth: usize, name: &str, pid: u32, path: Option<&str>, cmd: Option<&str>, mark: &str) -> String {
    let pad = "    ".repeat(depth);
    let born = win::process_started(pid).map(|t| format!(", started {}", clock(t))).unwrap_or_default();
    let mut o = format!("{pad}{}{name} (pid {pid}{born}){mark}\n", if depth > 0 { "└─ " } else { "" });
    let pad = format!("{pad}{}", if depth > 0 { "   " } else { "" });
    if let Some(p) = path {
        o += &format!("{pad}file: {p}\n");
    }
    if let Some(c) = cmd.map(str::trim).filter(|c| !c.is_empty()) {
        o += &format!("{pad}command: {}\n", cut(&c.replace(['\r', '\n'], " "), 1500));
    }
    o
}

/// The tree, oldest first. `chain`: the parent first.
fn tree_text(chain: &[Node], me: &Node, cmd: &str) -> String {
    let mut o = String::new();
    for (d, n) in chain.iter().rev().enumerate() {
        o += &node_text(d, &n.name, n.pid, n.path.as_deref(), reg::command_line(n.pid).as_deref(), "");
    }
    o + &node_text(chain.len(), &me.name, me.pid, me.path.as_deref(), Some(cmd), "   <-- THIS ALERT")
}

/// What `pid` started so far (at most 25 programs, 4 levels).
fn started_text(table: &HashMap<u32, Node>, pid: u32, depth: usize, left: &mut usize) -> String {
    let born = win::process_started(pid);
    let mut kids: Vec<&Node> = table.values().filter(|n| n.ppid == pid && n.pid != pid).collect();
    kids.sort_by_key(|n| n.pid);
    let mut o = String::new();
    for k in kids {
        // older than its "parent" = the process number was reused
        if *left == 0 || depth > 3 || matches!((born, win::process_started(k.pid)), (Some(p), Some(c)) if p > c) {
            continue;
        }
        *left -= 1;
        o += &node_text(depth, &k.name, k.pid, k.path.as_deref(), reg::command_line(k.pid).as_deref(), "");
        o += &started_text(table, k.pid, depth + 1, left);
    }
    o
}

fn network_text(pid: u32) -> String {
    let mut v: Vec<String> = net::tcp(false)
        .into_iter()
        .chain(net::udp())
        .filter(|c| c.pid == pid)
        .map(|c| match (c.udp, c.rport) {
            (true, _) => format!("UDP open on {}:{}", c.local, c.lport),
            (false, 0) => format!("TCP waiting for connections on {}:{}", c.local, c.lport),
            _ => format!("TCP {}:{} -> {}:{}{}", c.local, c.lport, c.remote, c.rport, if c.state == net::ESTABLISHED { " (connected)" } else { "" }),
        })
        .collect();
    v.sort();
    v.dedup();
    let more = v.len().saturating_sub(40);
    v.truncate(40);
    if more > 0 {
        v.push(format!("... and {more} more"));
    }
    v.join("\n")
}

/// What a command line says, taken apart.
fn command_parts(a: &mut Alert, cmd: &str) {
    a.add_evidence(COMMAND, cmd);
    a.add_evidence("Real command inside the wrapper", starter::inner(cmd).unwrap_or_default());
    let decoded = detect::decode_encoded(cmd);
    // only script hosts are judged: the same letters mean nothing on a browser's command line
    const HOSTS: &[&str] = &["powershell", "pwsh", "cmd", "script", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "wmic", "forfiles"];
    let low = cmd.to_lowercase();
    let host = HOSTS.iter().any(|h| low.contains(h));
    let mut why: Vec<String> = detect::script_risk(cmd).filter(|_| host).map(|r| r.1).unwrap_or_default().into_iter().map(|w| format!("- {w}")).collect();
    if let Some(d) = &decoded {
        why.extend(detect::script_text_risk(d).into_iter().map(|w| format!("- inside the encoded text: {w}")));
    }
    a.add_evidence("What the encoded text really says", decoded.unwrap_or_default());
    a.add_evidence("What is suspicious in the command", why.join("\n"));
    a.add_evidence(SCRIPT_FILE, starter::script_file(cmd).unwrap_or_default());
}

/// Evidence for a process whose chain and command are already known (a script start).
pub fn of_process(a: &mut Alert, chain: &[Node], me: &Node, cmd: &str) {
    command_parts(a, cmd);
    a.add_evidence("Event tree (who started who)", tree_text(chain, me, cmd));
    let (app, path, why) = starter::describe(&starter::app_of(chain, starter::genuine));
    a.add_evidence("The app behind it", format!("{app}{}\n{why}", path.map(|p| format!("\n{p}")).unwrap_or_default()));
}

/// Complete an alert just before it is signed into the log. `chain_of` fills in starters that are gone.
pub fn gather(a: &mut Alert, chain_of: impl Fn(u32, Vec<Node>) -> Vec<Node>) {
    let known = a.part(COMMAND).map(String::from);
    let Some(pid) = a.pid.filter(|p| *p > 4) else {
        if let Some(c) = known {
            command_parts(a, &c);
        }
        return;
    };
    let table = silent::table();
    let cmd = known.or_else(|| reg::command_line(pid)).unwrap_or_default();
    match table.get(&pid) {
        Some(me) => {
            if a.part("Event tree (who started who)").is_none() {
                let chain = chain_of(pid, silent::chain(&table, pid, me.ppid));
                of_process(a, &chain, me, &cmd);
            }
            a.add_evidence("What it started", started_text(&table, pid, 0, &mut 25));
            a.add_evidence("Its network connections", network_text(pid));
        }
        None => {
            command_parts(a, &cmd);
            a.add_evidence("State", "This process had already closed when ANGEL wrote the alert down.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use angel_core::alert::{Category, Severity};

    #[test]
    fn a_live_process_is_written_down_whole() {
        // this test starts cmd > ping: the alert is about cmd
        let mut c = std::process::Command::new("cmd.exe").args(["/c", "ping -n 20 127.0.0.1 >nul"]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let mut a = Alert::new(Category::SilentScript, Severity::High, "x").pid(c.id());
        gather(&mut a, |_, c| c);
        let kids: Vec<u32> = silent::table().values().filter(|n| n.ppid == c.id()).map(|n| n.pid).collect();
        for k in kids {
            let _ = std::process::Command::new("taskkill").args(["/f", "/pid", &k.to_string()]).output();
        }
        let _ = c.kill();
        let _ = c.wait();
        assert!(a.part(COMMAND).unwrap().contains("ping -n 20"));
        let tree = a.part("Event tree (who started who)").unwrap();
        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_string();
        assert!(tree.contains(&me) && tree.contains("<-- THIS ALERT"), "{tree}");
        assert!(tree.find(&me).unwrap() < tree.find("THIS ALERT").unwrap(), "the starter comes first");
        assert!(a.part("What it started").unwrap().to_lowercase().contains("ping"), "{:?}", a.evidence);
    }

    #[test]
    fn encoded_text_is_read_and_a_closed_process_is_said() {
        let mut a = Alert::new(Category::TokenTheft, Severity::High, "x").pid(0x7FFF_FFF0).evidence(COMMAND, "powershell -w hidden -enc dwBoAG8AYQBtAGkA");
        gather(&mut a, |_, c| c);
        assert_eq!(a.part("What the encoded text really says"), Some("whoami"));
        assert!(a.part("What is suspicious in the command").unwrap().contains("HIDDEN"));
        assert!(a.part("State").unwrap().contains("already closed"));
    }
}
