//! NETWORK WATCH: a program is talking to the outside the way malware does.
//! It reads the Windows TCP connection table (same source as the ports module) every few seconds —
//! no driver, no packet capture, no promiscuous mode — and watches each program's OUTBOUND
//! connections to public addresses:
//!   - BEACON: the same program calls the same outside address again and again on a steady timer
//!     (a command-and-control heartbeat);
//!   - BACKDOOR PORT: a program dials out to a port remote-access trojans are known for;
//!   - PORT SCAN: a program hits many ports on one outside host in seconds (looking for a way in).
//! Read-only. ANGEL never blocks, drops or changes a connection: it only tells the owner.
//! First the connection must be NEW (seen now but not the previous look), so a steady download is
//! not counted again and again.

use crate::detectors::net::{self, Conn};
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::win;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Ports that a normal program almost never dials OUT to, but remote-access trojans do.
pub const BAD_PORTS: &[u16] = &[
    1337, 31337, // "leet" / Back Orifice family
    4444, 4445, // Metasploit / common reverse-shell default
    5555, // Android ADB / several RATs
    6666, 6667, 6668, 6669, // IRC bot command channels
    7777, 1604, 12345, 54321, 9871, // NetBus / classic RAT defaults
];

/// True when the address is out on the internet (not this PC, the LAN, or a multicast group).
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return public_v4(v4);
            }
            let seg = a.segments();
            !a.is_loopback()
                && !a.is_unspecified()
                && (seg[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
                && (seg[0] & 0xfe00) != 0xfc00 // unique-local fc00::/7
                && (seg[0] & 0xff00) != 0xff00 // multicast ff00::/8
        }
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !a.is_private()
        && !a.is_loopback()
        && !a.is_link_local()
        && !a.is_multicast()
        && !a.is_broadcast()
        && !a.is_unspecified()
        && o[0] != 0
        && !(o[0] == 100 && (o[1] & 0xc0) == 64) // carrier-grade NAT 100.64.0.0/10
        && !(o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking 198.18.0.0/15
}

/// Given the times (unix seconds, ascending) a program called one address, return the beacon
/// period if the last several calls are evenly spaced (a steady heartbeat), else None.
pub fn beacon_period(times: &[u64]) -> Option<u64> {
    const NEED: usize = 6;
    if times.len() < NEED {
        return None;
    }
    let last = &times[times.len() - NEED..];
    let gaps: Vec<u64> = last.windows(2).map(|w| w[1].saturating_sub(w[0])).collect();
    let mut sorted = gaps.clone();
    sorted.sort_unstable();
    let med = sorted[sorted.len() / 2];
    // a heartbeat is regular and not too fast (chatty apps) or too slow (hours)
    if !(5..=3600).contains(&med) {
        return None;
    }
    let (lo, hi) = (med * 4 / 5, med * 6 / 5 + 1);
    gaps.iter().all(|&g| g >= lo && g <= hi).then_some(med)
}

/// One outbound connection a program just opened: (remote ip, remote port, unix seconds).
pub type Hit = (IpAddr, u16, u64);

pub enum Scan {
    /// many ports on one host in a short window (looking for an open door)
    Ports { host: IpAddr, ports: usize },
}

/// Does this program's recent connections look like a port scan? `recent` = hits in the last ~30 s.
pub fn find_scan(recent: &[Hit]) -> Option<Scan> {
    const PORTS_PER_HOST: usize = 40;
    let mut by_host: HashMap<IpAddr, HashSet<u16>> = HashMap::new();
    for &(ip, port, _) in recent {
        by_host.entry(ip).or_default().insert(port);
    }
    by_host.into_iter().find(|(_, ports)| ports.len() >= PORTS_PER_HOST).map(|(host, ports)| Scan::Ports { host, ports: ports.len() })
}

type Tuple = (IpAddr, u16, IpAddr, u16);

struct Watch {
    /// (program, remote ip) -> times it was called (for beacon detection)
    calls: HashMap<(String, IpAddr), Vec<u64>>,
    /// program -> its recent outbound hits (for scan detection)
    recent: HashMap<String, Vec<Hit>>,
    /// connections that were already open at the previous look
    active: HashSet<Tuple>,
}

impl Watch {
    fn new() -> Watch {
        Watch { calls: HashMap::new(), recent: HashMap::new(), active: HashSet::new() }
    }

    fn poll(&mut self, ctx: &Ctx, seen: &mut Seen, now: u64) {
        let conns = net::tcp(false);
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut now_active = HashSet::new();
        for c in &conns {
            // only live connections this PC opened OUTWARD to a public address
            if c.state != net::ESTABLISHED || c.pid == 0 || c.pid == 4 || !public_ip(c.remote) {
                continue;
            }
            let tuple: Tuple = (c.local, c.lport, c.remote, c.rport);
            now_active.insert(tuple);
            if self.active.contains(&tuple) {
                continue; // not new: a connection still open from before
            }
            let proc = names
                .entry(c.pid)
                .or_insert_with(|| {
                    let p = win::process_path(c.pid).unwrap_or_default();
                    if p.is_empty() {
                        format!("pid {}", c.pid)
                    } else {
                        p
                    }
                })
                .clone();
            self.on_new(ctx, seen, &proc, c, now);
        }
        self.active = now_active;
        self.prune(now);
    }

    fn on_new(&mut self, ctx: &Ctx, seen: &mut Seen, proc: &str, c: &Conn, now: u64) {
        let pname = short(proc);
        // 1. backdoor port
        if BAD_PORTS.contains(&c.rport) && seen.first(&format!("badport|{proc}|{}|{}", c.remote, c.rport)) {
            let crit = matches!(c.rport, 4444 | 4445 | 31337 | 1337);
            ctx.report(
                Alert::new(Category::NetworkCallout, if crit { Severity::Critical } else { Severity::High }, format!("{pname} dialed out to backdoor port {}", c.rport))
                    .detail(format!("{pname} opened a connection to {}:{} — a port used by remote-access trojans, not normal apps. If you did not start a tool that uses it, a backdoor may be calling home.", c.remote, c.rport))
                    .path(proc.to_string())
                    .pid(c.pid),
            );
        }
        // 2. beacon (steady heartbeat to one address)
        let v = self.calls.entry((proc.to_string(), c.remote)).or_default();
        v.push(now);
        if let Some(period) = beacon_period(v) {
            if seen.first(&format!("beacon|{proc}|{}", c.remote)) {
                ctx.report(
                    Alert::new(Category::NetworkCallout, Severity::High, format!("{pname} is beaconing to {} every {}", c.remote, fmt_secs(period)))
                        .detail(format!("{pname} has called {}:{} {} times on a steady {}-second timer. A regular heartbeat to one outside address is how malware checks in with its control server. If this is an app you know (chat, cloud sync), you can ignore it.", c.remote, c.rport, v.len(), period))
                        .path(proc.to_string())
                        .pid(c.pid),
                );
            }
        }
        // 3. port scan (many ports on one host, fast)
        let r = self.recent.entry(proc.to_string()).or_default();
        r.push((c.remote, c.rport, now));
        r.retain(|(_, _, t)| now.saturating_sub(*t) <= 30);
        if let Some(Scan::Ports { host, ports }) = find_scan(r) {
            if seen.first(&format!("scan|{proc}|{host}|{}", now / 30)) {
                ctx.report(
                    Alert::new(Category::NetworkCallout, Severity::High, format!("{pname} is port-scanning {host}"))
                        .detail(format!("{pname} tried {ports} different ports on {host} in under 30 seconds. That is how malware hunts for a way into another machine; normal programs do not do this."))
                        .path(proc.to_string())
                        .pid(c.pid),
                );
            }
        }
    }

    fn prune(&mut self, now: u64) {
        for v in self.calls.values_mut() {
            v.retain(|t| now.saturating_sub(*t) <= 3600);
            if v.len() > 64 {
                let n = v.len() - 64;
                v.drain(0..n);
            }
        }
        self.calls.retain(|_, v| !v.is_empty());
        self.recent.retain(|_, v| {
            v.retain(|(_, _, t)| now.saturating_sub(*t) <= 30);
            !v.is_empty()
        });
        // hard caps so a flood of connections can never grow memory without bound
        if self.calls.len() > 4000 {
            self.calls.clear();
        }
        if self.recent.len() > 2000 {
            self.recent.clear();
        }
    }
}

fn short(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

fn fmt_secs(s: u64) -> String {
    if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

pub fn run(ctx: &Ctx) {
    let mut seen = Seen::load(ctx, "network");
    let mut w = Watch::new();
    loop {
        if !ctx.wait(Duration::from_secs(3)) {
            return;
        }
        w.poll(ctx, &mut seen, angel_core::now_secs());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn public_vs_private() {
        let pub_ = |s: &str| public_ip(s.parse().unwrap());
        assert!(pub_("8.8.8.8"));
        assert!(pub_("203.0.113.9"));
        assert!(!pub_("192.168.1.10"));
        assert!(!pub_("10.0.0.5"));
        assert!(!pub_("172.16.3.4"));
        assert!(!pub_("127.0.0.1"));
        assert!(!pub_("169.254.1.1"));
        assert!(!pub_("100.100.0.1")); // CGNAT
        assert!(!pub_("224.0.0.251")); // multicast
        assert!(public_ip(IpAddr::V6("2606:4700:4700::1111".parse().unwrap())));
        assert!(!public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!public_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!public_ip(IpAddr::V6("fd00::1".parse().unwrap())));
    }

    #[test]
    fn steady_heartbeat_is_a_beacon() {
        // every 30 s, a little jitter
        let t: Vec<u64> = vec![0, 30, 61, 89, 121, 150, 180];
        assert_eq!(beacon_period(&t), Some(30));
        // irregular human browsing is not a beacon
        let t2: Vec<u64> = vec![0, 2, 40, 41, 300, 900];
        assert_eq!(beacon_period(&t2), None);
        // too few calls
        assert_eq!(beacon_period(&[0, 30, 60]), None);
        // too fast (chatty app, sub-5s) is ignored
        let t3: Vec<u64> = vec![0, 1, 2, 3, 4, 5, 6];
        assert_eq!(beacon_period(&t3), None);
    }

    #[test]
    fn many_ports_on_one_host_is_a_scan() {
        let host: IpAddr = "203.0.113.5".parse().unwrap();
        let hits: Vec<Hit> = (0..45).map(|p| (host, 1000 + p as u16, 10u64)).collect();
        assert!(matches!(find_scan(&hits), Some(Scan::Ports { ports, .. }) if ports >= 40));
        // a few ports (normal app with a handful of connections) is not a scan
        let few: Vec<Hit> = (0..5).map(|p| (host, 1000 + p as u16, 10u64)).collect();
        assert!(find_scan(&few).is_none());
        // many hosts but only one or two ports each (a browser / CDN) is not a scan
        let web: Vec<Hit> = (0..60).map(|i| (IpAddr::V4(Ipv4Addr::new(203, 0, 113, i as u8)), 443, 10u64)).collect();
        assert!(find_scan(&web).is_none());
    }
}
