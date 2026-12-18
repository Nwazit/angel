//! REMOTE DESKTOP: someone else may be controlling this PC.
//!  1. A Remote Desktop (RDP) session connects: who, from which computer / IP.        (every time)
//!  2. A remote-control program runs (AnyDesk, TeamViewer, RustDesk, VNC ... 40 tools). (once per program file)
//!  3. What the remote side DOES: a shell / attacker tool (cmd, PowerShell, certutil, net, schtasks ...)
//!     started by a remote-control program (or anything it started), or inside an RDP session. (every time)
//! Nothing is stopped: the owner decides if it is his own session.

use crate::detectors::procs::{self, Proc};
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect;
use angel_core::win;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use windows::core::PWSTR;
use windows::Win32::System::RemoteDesktop::*;

pub struct RdpSession {
    pub id: u32,
    pub user: String,
    pub client: String,
    pub address: String,
}

/// Remote Desktop sessions with a signed-in user.
pub fn rdp_sessions() -> Vec<RdpSession> {
    let mut out = vec![];
    unsafe {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut n = 0u32;
        if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut n).is_err() {
            return out;
        }
        for s in std::slice::from_raw_parts(list, n as usize) {
            if s.SessionId == 0 || !(s.State == WTSActive || s.State == WTSConnected) {
                continue;
            }
            let q = |class: WTS_INFO_CLASS| -> Option<Vec<u8>> {
                let mut p = PWSTR::null();
                let mut len = 0u32;
                WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), s.SessionId, class, &mut p, &mut len).ok()?;
                let v = std::slice::from_raw_parts(p.0 as *const u8, len as usize).to_vec();
                WTSFreeMemory(p.0 as *mut _);
                Some(v)
            };
            let text = |class| q(class).map(|b| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect::<Vec<_>>())).unwrap_or_default();
            let proto = q(WTSClientProtocolType).filter(|b| b.len() >= 2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
            let user = text(WTSUserName);
            if proto != 2 || user.is_empty() {
                continue; // 2 = RDP
            }
            let domain = text(WTSDomainName);
            let address = q(WTSClientAddress)
                .filter(|b| b.len() >= std::mem::size_of::<WTS_CLIENT_ADDRESS>())
                .map(|b| {
                    let a = &*(b.as_ptr() as *const WTS_CLIENT_ADDRESS);
                    match a.AddressFamily {
                        2 => format!("{}.{}.{}.{}", a.Address[2], a.Address[3], a.Address[4], a.Address[5]),
                        23 => "IPv6 address".into(),
                        _ => "unknown address".into(),
                    }
                })
                .unwrap_or_else(|| "unknown address".into());
            out.push(RdpSession { id: s.SessionId, user: if domain.is_empty() { user } else { format!("{domain}\\{user}") }, client: text(WTSClientName), address });
        }
        WTSFreeMemory(list as *mut _);
    }
    out
}

pub fn run(ctx: &Ctx) {
    let mut seen_tools = Seen::load(ctx, "remote-tools");
    let mut rdp_known: HashSet<(u32, String)> = HashSet::new();
    let mut prev: HashMap<u32, Proc> = HashMap::new();
    // processes under remote control: remote-control programs and everything they started
    let mut tainted: HashMap<u32, String> = HashMap::new();
    let mut first = true;
    loop {
        // 1. RDP sessions
        let rdp = rdp_sessions();
        let now: HashSet<(u32, String)> = rdp.iter().map(|s| (s.id, s.user.clone())).collect();
        for s in &rdp {
            if rdp_known.insert((s.id, s.user.clone())) {
                ctx.report(
                    Alert::new(Category::RemoteDesktop, Severity::High, format!("Remote Desktop session open: {} is connected", s.user))
                        .detail(format!(
                            "Someone is signed in to this PC over Remote Desktop (session {}). From computer '{}', {}. If this is not you, they can see the screen, open files and run programs. ANGEL did not disconnect it.",
                            s.id, if s.client.is_empty() { "?" } else { &s.client }, s.address
                        ))
                        .account(s.user.clone())
                        .inspect("rdp"),
                );
            }
        }
        rdp_known.retain(|k| now.contains(k)); // reconnects are reported again
        let rdp_ids: HashSet<u32> = rdp.iter().map(|s| s.id).collect();

        // 2 + 3. processes
        let cur = procs::snapshot();
        tainted.retain(|pid, _| cur.contains_key(pid));
        for p in cur.values() {
            if let Some(tool) = detect::remote_tool(&p.name) {
                if !tainted.contains_key(&p.pid) {
                    tainted.insert(p.pid, tool.to_string());
                    if let Some(path) = win::process_path(p.pid) {
                        if seen_tools.first(&path) {
                            let info = win::program_info(&path);
                            let place = detect::risky_location(&path);
                            let sev = if place.is_some() || !info.trusted { Severity::Critical } else { Severity::High };
                            let mut d = format!("{tool} lets another computer see and control this PC. ");
                            if let Some(r) = place {
                                d += &format!("This copy {r}: attackers drop portable copies there. ");
                            }
                            d += &format!("Signature: {}. ", info.signer);
                            if let Some(age) = &info.age {
                                d += &format!("File created {age}. ");
                            }
                            d += "If you did not install it yourself, someone may have remote access. ANGEL did not stop it.";
                            ctx.report(Alert::new(Category::RemoteDesktop, sev, format!("Remote-control program running: {tool}")).detail(d).program(&info, p.pid));
                        }
                    }
                }
            }
        }
        // new processes (oldest parents first so a chain cmd -> powershell is followed in one pass)
        let mut fresh: Vec<&Proc> = cur.values().filter(|p| !prev.contains_key(&p.pid)).collect();
        fresh.sort_by_key(|p| p.pid);
        for _ in 0..3 {
            for p in &fresh {
                if tainted.contains_key(&p.pid) {
                    continue;
                }
                if let Some(by) = tainted.get(&p.ppid).cloned() {
                    tainted.insert(p.pid, by);
                }
            }
        }
        if !first {
            for p in fresh {
                if !detect::attacker_tool(&p.name) {
                    continue;
                }
                let via_tool = tainted.get(&p.pid).filter(|_| detect::remote_tool(&p.name).is_none()).cloned();
                let in_rdp = procs::session_of(p.pid).filter(|s| rdp_ids.contains(s));
                if via_tool.is_none() && in_rdp.is_none() {
                    continue;
                }
                let parent = cur.get(&p.ppid).map(|q| q.name.clone()).unwrap_or_else(|| format!("pid {}", p.ppid));
                let headline = match &via_tool {
                    Some(t) => format!("{t} session started {}", p.name),
                    None => format!("{} started inside a Remote Desktop session", p.name),
                };
                let mut a = Alert::new(Category::RemoteDesktop, Severity::Critical, headline).detail(format!(
                    "{} (started by {parent}) is a command / admin tool that intruders use to run code, add users, download files or copy data out. It started {}. ANGEL did not stop it.",
                    p.name,
                    match &via_tool {
                        Some(t) => format!("from a {t} remote-control session"),
                        None => format!("in Remote Desktop session {}", in_rdp.unwrap_or(0)),
                    }
                ));
                if let Some(path) = win::process_path(p.pid) {
                    let info = win::program_info(&path);
                    a = a.program(&info, p.pid);
                } else {
                    a = a.process(p.name.clone()).pid(p.pid);
                }
                ctx.report(a);
            }
        }
        prev = cur;
        first = false;
        if !ctx.wait(Duration::from_secs(2)) {
            return;
        }
    }
}
