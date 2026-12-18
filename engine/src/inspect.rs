//! Live deep views for the per-watcher inspector screens. Read-only: each builder takes a snapshot
//! of one watcher's whole domain and returns it as a titled table. Nothing is ever blocked, changed,
//! or probed on the network - the port view reads this PC's own socket table, it does not scan.
//!
//! Speed matters: the control pipe cuts any reply that takes over 2 seconds, so every builder must
//! stay well under that. The port view checks each program's signature at most once (programs open
//! many sockets) and stops checking signatures after a time budget, marking the rest "not checked".

use crate::detectors::net::{self, Conn};
use crate::engine::Shared;
use angel_core::detect;
use angel_core::proto::{InspectRow, Inspection};
use angel_core::win;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn build(sh: &Arc<Shared>, topic: &str) -> Inspection {
    match topic {
        "ports" => ports_view(sh),
        _ => Inspection {
            topic: topic.into(),
            title: "Deep view not ready".into(),
            summary: format!("A detailed view for '{topic}' is not built yet."),
            columns: vec![],
            rows: vec![],
        },
    }
}

fn reach_of(c: &Conn) -> String {
    if c.local.is_unspecified() {
        "any network".into()
    } else {
        c.local.to_string()
    }
}

/// Every open TCP listener and bound UDP socket the network could reach, the program behind it,
/// where it is reachable from, and ANGEL's read of it. Suspicious first.
fn ports_view(sh: &Arc<Shared>) -> Inspection {
    let start = Instant::now();
    let budget = Duration::from_millis(1500); // stay under the pipe's 2 s cut
    let mut rows = vec![];
    let mut suspicious = 0u32;
    // one signature check per program PATH, not per socket (a program opens many sockets)
    let mut trusted_cache: HashMap<String, bool> = HashMap::new();
    for c in net::tcp(true).into_iter().chain(net::udp()) {
        if c.local.is_loopback() {
            continue; // loopback = only this PC can reach it
        }
        let proto = if c.udp { "UDP" } else { "TCP" };
        let path = match win::process_path(c.pid) {
            Some(p) => p,
            None => {
                rows.push(InspectRow { cells: vec![proto.into(), c.lport.to_string(), format!("pid {}", c.pid), reach_of(&c), "system".into()], flag: 0 });
                continue;
            }
        };
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
        let protected = detect::protected_location(&path);
        let risky = detect::risky_location(&path);
        let fake = detect::fake_system_name(&path);
        let known = detect::backdoor_port(c.lport);
        // signature is the only slow step: cache it per path and stop once the budget runs out
        let checked = protected || trusted_cache.contains_key(&path) || start.elapsed() < budget;
        let trusted = if protected {
            true
        } else if let Some(t) = trusted_cache.get(&path) {
            *t
        } else if checked {
            let t = win::signature(&path).trusted(&path);
            trusted_cache.insert(path.clone(), t);
            t
        } else {
            true // not checked this pass: do not cry wolf
        };
        let unsigned = checked && !trusted;
        let (flag, status) = if !(risky.is_some() || fake || unsigned || known.is_some()) {
            (0u8, if checked { "normal".to_string() } else { "not checked (fast view)".to_string() })
        } else {
            let strong = (risky.is_some() || fake) && (unsigned || known.is_some());
            let f = if strong || risky.is_some() || fake || unsigned { 2 } else { 1 };
            let mut why: Vec<&str> = vec![];
            if unsigned {
                why.push("unsigned");
            }
            if risky.is_some() {
                why.push("risky folder");
            }
            if fake {
                why.push("fake system name");
            }
            let mut s = why.join(", ");
            if let Some(k) = known {
                if !s.is_empty() {
                    s.push_str(" · ");
                }
                s.push_str(k);
            }
            if s.is_empty() {
                s = "known remote port".into();
            }
            (f, s)
        };
        if flag == 2 {
            suspicious += 1;
        }
        rows.push(InspectRow { cells: vec![proto.into(), c.lport.to_string(), name, reach_of(&c), status], flag });
    }
    rows.sort_by(|a, b| b.flag.cmp(&a.flag).then_with(|| a.cells[1].parse::<u16>().unwrap_or(0).cmp(&b.cells[1].parse::<u16>().unwrap_or(0))));
    let watcher = if sh.module_on("ports") { "watcher ON" } else { "watcher OFF" };
    let summary = format!("{} open port{} · {} suspicious · {}", rows.len(), if rows.len() == 1 { "" } else { "s" }, suspicious, watcher);
    Inspection {
        topic: "ports".into(),
        title: "Backdoor ports — what is open right now".into(),
        summary,
        columns: vec!["Proto".into(), "Port".into(), "Program".into(), "Reachable from".into(), "ANGEL's read".into()],
        rows,
    }
}
