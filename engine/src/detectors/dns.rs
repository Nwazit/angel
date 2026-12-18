//! DNS / PROXY: someone re-routes your internet. Watches
//!  - the hosts file (new lines that send a name somewhere else)
//!  - the DNS servers of every network card (set by hand / by malware, not by your router)
//!  - each user's proxy and auto-proxy script (all web traffic through a stranger)
//!  - trusted root certificates (a new root lets someone read your HTTPS traffic)
//! First run = baseline (nothing reported). Nothing is ever changed.

use crate::detectors::reg::{self, HKLM, HKU};
use crate::modules::Ctx;
use angel_core::alert::{Alert, Category, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const IFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const IFACES6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
const ROOTS: &str = r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates";
const INET: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    pub hosts: BTreeSet<String>,
    /// interface -> static DNS servers
    pub dns: BTreeMap<String, String>,
    /// SID -> "on|server|pac"
    pub proxy: BTreeMap<String, String>,
    /// "HKLM" / SID -> thumbprints
    pub roots: BTreeSet<String>,
    pub hosts_ok: bool,
}

fn hosts_path() -> String {
    format!(r"{}\System32\drivers\etc\hosts", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
}

/// Real lines of the hosts file ("ip name"), comments dropped.
fn hosts() -> Option<BTreeSet<String>> {
    let b = std::fs::read(hosts_path()).ok()?;
    Some(
        String::from_utf8_lossy(&b)
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase())
            .filter(|l| l.contains(' '))
            .collect(),
    )
}

pub fn snapshot() -> State {
    let mut s = State::default();
    if let Some(h) = hosts() {
        s.hosts = h;
        s.hosts_ok = true;
    }
    for base in [IFACES, IFACES6] {
        if let Some(k) = reg::open(HKLM, base) {
            for i in k.subkeys() {
                if let Some(v) = k.sub(&i).and_then(|ik| ik.get("NameServer")).map(|v| v.text()).filter(|v| !v.trim().is_empty()) {
                    s.dns.insert(format!("{base}\\{i}"), v.replace(' ', ","));
                }
            }
        }
    }
    for (sid, _) in reg::user_hives() {
        if let Some(k) = reg::open(HKU, &format!(r"{sid}\{INET}")) {
            let on = k.get("ProxyEnable").and_then(|v| v.num()).unwrap_or(0);
            let server = k.get("ProxyServer").map(|v| v.text()).unwrap_or_default();
            let pac = k.get("AutoConfigURL").map(|v| v.text()).unwrap_or_default();
            if on != 0 || !pac.is_empty() {
                s.proxy.insert(sid.clone(), format!("{}|{server}|{pac}", if on != 0 { "on" } else { "off" }));
            }
        }
        if let Some(k) = reg::open(HKU, &format!(r"{sid}\Software\Microsoft\SystemCertificates\Root\Certificates")) {
            for t in k.subkeys() {
                s.roots.insert(format!("{sid}|{t}"));
            }
        }
    }
    if let Some(k) = reg::open(HKLM, ROOTS) {
        for t in k.subkeys() {
            s.roots.insert(format!("HKLM|{t}"));
        }
    }
    s
}

fn is_loopback(ip: &str) -> bool {
    ip == "0.0.0.0" || ip.starts_with("127.") || ip == "::1" || ip == "::"
}

pub fn diff(old: &State, new: &State) -> Vec<Alert> {
    let mut out = vec![];
    if old.hosts_ok && new.hosts_ok {
        for l in new.hosts.difference(&old.hosts) {
            let mut it = l.split(' ');
            let ip = it.next().unwrap_or("");
            let names: Vec<&str> = it.collect();
            let redirect = !is_loopback(ip);
            out.push(
                Alert::new(Category::DnsProxy, if redirect { Severity::Critical } else { Severity::Medium }, if redirect { format!("Hosts file now sends {} to {ip}", names.join(", ")) } else { format!("Hosts file now blocks {}", names.join(", ")) })
                    .detail(if redirect {
                        format!("A new line in the hosts file sends {} to the address {ip}. Your PC will open THAT server instead of the real site: this is how fake bank / login pages are served.", names.join(", "))
                    } else {
                        format!("A new line blocks {}. Ad-blockers do this; malware also does it to block antivirus and Windows Update sites.", names.join(", "))
                    })
                    .path(hosts_path()),
            );
        }
    }
    for (k, v) in &new.dns {
        if old.dns.get(k) != Some(v) {
            let card = k.rsplit('\\').next().unwrap_or(k);
            out.push(
                Alert::new(Category::DnsProxy, Severity::High, format!("DNS servers set by hand: {v}"))
                    .detail(format!("A network card ({card}) now asks {v} for every website address, instead of your router. A stranger DNS can send you to fake sites. If you set this yourself (1.1.1.1, 8.8.8.8 ...), ignore it."))
                    .inspect(format!("reg:HKLM\\{k}")),
            );
        }
    }
    for (sid, v) in &new.proxy {
        if old.proxy.get(sid) != Some(v) {
            let mut p = v.split('|');
            let (on, server, pac) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
            let route = if !pac.is_empty() { format!("the auto-proxy script {pac}") } else { format!("the proxy {server}") };
            if on == "on" || !pac.is_empty() {
                out.push(
                    Alert::new(Category::DnsProxy, Severity::Critical, format!("Web traffic now goes through {route}"))
                        .detail(format!("Internet Settings of this user now send every web page through {route}. A stranger proxy can read and change what you browse. If you did not set it, Settings > Network > Proxy shows it."))
                        .inspect(format!("reg:HKU\\{sid}\\{INET}")),
                );
            }
        }
    }
    for r in new.roots.difference(&old.roots) {
        let (place, thumb) = r.split_once('|').unwrap_or(("", r));
        let key = if place == "HKLM" { format!(r"HKLM\{ROOTS}\{thumb}") } else { format!(r"HKU\{place}\Software\Microsoft\SystemCertificates\Root\Certificates\{thumb}") };
        out.push(
            Alert::new(Category::DnsProxy, Severity::High, "New trusted root certificate")
                .detail(format!("A root certificate ({thumb}) was added to the trusted list{}. With its own root, a program can read your HTTPS traffic (passwords, banking). Some antivirus / dev tools do this; if you do not know it, check it.", if place == "HKLM" { " for the whole PC" } else { " for one user" }))
                .inspect(format!("reg:{key}")),
        );
    }
    out
}

pub fn run(ctx: &Ctx) {
    let file = ctx.data_dir().map(|d| d.join("dns.json"));
    let saved: Option<State> = file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok());
    let mut old = saved.unwrap_or_else(snapshot);
    let save = |s: &State| {
        if let (Some(p), Ok(b)) = (&file, serde_json::to_vec(s)) {
            let _ = angel_core::write_atomic(p, &b);
        }
    };
    save(&old);
    loop {
        // compare right away too: a change made while ANGEL was off is still reported
        let new = snapshot();
        if new != old {
            for a in diff(&old, &new) {
                ctx.report(a);
            }
            save(&new);
            old = new;
        }
        if !ctx.wait(Duration::from_secs(5)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_and_diffs() {
        let a = snapshot();
        assert!(a.hosts_ok);
        let mut b = a.clone();
        b.hosts.insert("6.6.6.6 www.paypal.com".into());
        b.hosts.insert("0.0.0.0 ads.example.com".into());
        let d = diff(&a, &b);
        assert_eq!(d.len(), 2);
        assert!(d.iter().any(|x| x.severity == Severity::Critical && x.headline.contains("paypal")));
    }
}
