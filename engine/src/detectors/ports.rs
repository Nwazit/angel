//! BACKDOOR PORT: a program opens a port that the network can reach (a door into this PC).
//! Reported when the program is suspicious: unsigned, living in AppData / Temp / Downloads, wearing a fake
//! system name, or using a port that backdoors / RATs use. Normal signed apps in Program Files stay quiet.
//! Each (program, port) is reported once, ever (a reboot does not repeat it).

use crate::detectors::net;
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect;
use angel_core::win;
use std::collections::HashSet;
use std::time::Duration;

pub fn run(ctx: &Ctx) {
    let mut seen = Seen::load(ctx, "ports");
    let mut checked: HashSet<(u32, u16, bool)> = HashSet::new();
    loop {
        // TCP listeners and UDP bound sockets: both are doors the network can reach
        for c in net::tcp(true).into_iter().chain(net::udp()) {
            if c.local.is_loopback() || !checked.insert((c.pid, c.lport, c.udp)) {
                continue; // loopback = only this PC can reach it
            }
            if let Some(a) = judge(&c) {
                // a temporary UDP port is a new random number every time: one alert per program, not per number
                let port = if temporary(c.udp, c.lport) { "temp".to_string() } else { c.lport.to_string() };
                if seen.first(&format!("{}|{port}|{}", a.path.clone().unwrap_or_default(), if c.udp { "u" } else { "t" })) {
                    ctx.report(a);
                }
            }
        }
        if checked.len() > 5000 {
            checked.clear();
        }
        if !ctx.wait(Duration::from_secs(4)) {
            return;
        }
    }
}

/// Windows hands out these UDP ports for one call / one page load and takes them back.
pub fn temporary(udp: bool, port: u16) -> bool {
    udp && port >= 49152
}

/// Normal browser / call traffic, not a door: a program with a VALID signature installed in AppData
/// (Comet, Discord, Obsidian ...) using a temporary UDP port (video calls, HTTP/3) or 5353 (finding
/// Chromecasts and printers). Never for Temp / Downloads, unsigned programs or known backdoor ports.
pub fn everyday_udp(udp: bool, port: u16, signed: bool, fake: bool, risky: Option<&str>) -> bool {
    udp && signed && !fake && (temporary(udp, port) || port == 5353) && detect::backdoor_port(port).is_none() && risky.map_or(true, |r| r.contains("AppData"))
}

/// The rule, for one listening socket. None = nothing suspicious.
pub fn judge(c: &net::Conn) -> Option<Alert> {
    let path = win::process_path(c.pid)?; // gone already, or the kernel itself (pid 4)
    let protected = detect::protected_location(&path);
    let risky = detect::risky_location(&path);
    let fake = detect::fake_system_name(&path);
    let known = detect::backdoor_port(c.lport);
    let sig = if protected { None } else { Some(win::signature_cached(&path)) };
    let unsigned = sig.as_ref().map(|s| !s.trusted(&path)).unwrap_or(false);
    if !(risky.is_some() || fake || unsigned || known.is_some()) || everyday_udp(c.udp, c.lport, !unsigned, fake, risky) {
        return None;
    }
    let sev = if (risky.is_some() || fake) && (unsigned || known.is_some()) {
        Severity::Critical
    } else if risky.is_some() || fake || unsigned {
        Severity::High
    } else {
        Severity::Medium // signed program in Program Files / Windows on a well-known remote port (e.g. RDP 3389)
    };
    let info = win::program_info(&path);
    let mut who = if unsigned { "an unsigned program".to_string() } else { "a program".to_string() };
    if let Some(r) = risky {
        // "runs from AppData (where ...)" -> "AppData"
        let place = r.split(['(', ',']).next().unwrap_or(r).trim().trim_start_matches("runs from ").trim_start_matches("a ").trim_start_matches("an ").trim_start_matches("the ");
        who += &format!(" in {place}");
    }
    let proto = if c.udp { "UDP" } else { "TCP" };
    let headline = format!("New open {proto} port {} opened by {}{}", c.lport, if risky.is_none() && !unsigned { info.name.clone() } else { format!("{who}: {}", info.name) }, if fake { " with a fake system name" } else { "" });
    let reach = if c.local.is_unspecified() { "every network (Wi-Fi, LAN, internet if forwarded)".to_string() } else { format!("address {}", c.local) };
    let mut d = vec![format!("{proto} {}:{} is open to {reach}.", c.local, c.lport)];
    if let Some(k) = known {
        d.push(format!("Port {} = {k}.", c.lport));
    }
    if let Some(r) = risky {
        d.push(format!("The program {r}."));
    }
    if fake {
        d.push(format!("'{}' pretends to be a Windows program but is not in System32.", info.name));
    }
    d.push(format!("Signature: {}.", info.signer));
    if let Some(age) = &info.age {
        d.push(format!("File created {age}."));
    }
    d.push("ANGEL did not touch it. Check the file before you remove or block it.".into());
    Some(Alert::new(Category::BackdoorPort, sev, headline).detail(d.join(" ")).program(&info, c.pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_calls_are_quiet_but_doors_are_not() {
        let appdata = detect::risky_location(r"C:\Users\a\AppData\Local\Perplexity\Comet\Application\comet.exe");
        let temp = detect::risky_location(r"C:\Users\a\AppData\Local\Temp\x.exe");
        assert!(everyday_udp(true, 56938, true, false, appdata), "Comet video call / HTTP3");
        assert!(everyday_udp(true, 5353, true, false, appdata), "Comet looking for Chromecasts");
        assert!(!everyday_udp(true, 56938, false, false, appdata), "unsigned");
        assert!(!everyday_udp(true, 56938, true, true, appdata), "fake system name");
        assert!(!everyday_udp(true, 56938, true, false, temp), "runs from Temp");
        assert!(!everyday_udp(true, 54321, true, false, appdata), "known backdoor port");
        assert!(!everyday_udp(true, 4444, true, false, appdata), "fixed port");
        assert!(!everyday_udp(false, 56938, true, false, appdata), "a TCP listener is a real door");
    }
}
