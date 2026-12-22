//! One page per watcher: everything in its domain right now, and a deep scan of just that domain.
//! Read-only: nothing is ever blocked, changed or probed on the network (the port page reads this
//! PC's own socket table, it does not scan).
//!
//! The control pipe cuts any reply that takes over 2 seconds, so pages are read on a background
//! thread and the pipe only hands out the last finished one (`running` = a newer one is on its way).
//! A deep scan adds what is too slow for a live page: file hashes, command lines, more places to look.

use crate::detectors::{accounts, cdp, dns, extensions, net, netwatch, ownprofile, persistence, ports, procs, reg, remote, silent, starter, stores};
use crate::engine::Shared;
use angel_core::alert::Severity;
use angel_core::detect;
use angel_core::proto::{InspectRow, Inspection};
use angel_core::win;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Slot {
    running: bool,
    now: String,
    at: Option<Instant>,
    data: Option<Inspection>,
}

/// (topic, deep) -> the last page and whether a new one is being read
#[derive(Default)]
pub struct Views(Mutex<HashMap<(String, bool), Slot>>);

fn read(sh: &Arc<Shared>, topic: &str, deep: bool, start: bool) -> Inspection {
    let key = (topic.to_string(), deep);
    let mut g = sh.views.0.lock().unwrap_or_else(|e| e.into_inner());
    if !angel_core::MODULES.iter().any(|m| m.0 == topic) {
        return Inspection { topic: topic.into(), summary: "Unknown watcher".into(), deep, ..Default::default() };
    }
    let slot = g.entry(key.clone()).or_default();
    if start && !slot.running {
        slot.running = true;
        slot.now = "Starting".into();
        let sh2 = sh.clone();
        let spawned = std::thread::Builder::new().name(format!("view-{topic}")).spawn(move || {
            unsafe {
                use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
                let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
            }
            let t0 = Instant::now();
            // a crash while reading a page must never take the engine down
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(&sh2, &key.0, deep)));
            let mut ins = r.unwrap_or_else(|_| Inspection { summary: "This page could not be read".into(), ..Default::default() });
            ins.topic = key.0.clone();
            ins.deep = deep;
            ins.took_ms = t0.elapsed().as_millis() as u64;
            ins.taken = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            let mut g = sh2.views.0.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(key, Slot { running: false, now: String::new(), at: Some(Instant::now()), data: Some(ins) });
        });
        if spawned.is_err() {
            slot.running = false;
        }
    }
    let mut out = slot.data.clone().unwrap_or_else(|| Inspection { topic: topic.into(), deep, ..Default::default() });
    out.running = slot.running;
    out.now = slot.now.clone();
    out
}

/// The live page. Read again when the last one is over 2 seconds old.
pub fn live(sh: &Arc<Shared>, topic: &str) -> Inspection {
    let old = {
        let g = sh.views.0.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&(topic.to_string(), false)).and_then(|s| s.at).map_or(true, |t| t.elapsed() > Duration::from_secs(2))
    };
    read(sh, topic, false, old)
}

/// The deep scan of one watcher: `start` begins it, then the UI asks again until `running` is false.
pub fn deep(sh: &Arc<Shared>, topic: &str, start: bool) -> Inspection {
    read(sh, topic, true, start)
}

/// What a page builder works with.
struct Look<'a> {
    sh: &'a Arc<Shared>,
    topic: &'a str,
    deep: bool,
    rows: Vec<InspectRow>,
    hashes: HashMap<String, String>,
}

impl Look<'_> {
    fn now(&self, what: &str) {
        let mut g = self.sh.views.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = g.get_mut(&(self.topic.to_string(), self.deep)) {
            s.now = what.to_string();
        }
    }
    fn stopping(&self) -> bool {
        self.sh.stop.load(Ordering::SeqCst)
    }
    fn add(&mut self, r: InspectRow) {
        self.rows.push(r);
    }
    /// File facts for a row: signature always, hash and age only in a deep scan.
    fn file(&mut self, mut r: InspectRow, path: &str) -> InspectRow {
        // Windows / Program Files (admin-only folders): the deep scan reads those hundreds of signatures
        let sig = if self.deep || !detect::protected_location(path) { win::signature_cached(path).text(path) } else { "in an admin-only folder (Deep scan checks it)".into() };
        r = r.d("File", path).d("Signature", sig);
        if self.deep {
            self.now(path);
            if let Some(a) = win::file_age(path) {
                r = r.d("File created", a);
            }
            let h = self.hashes.entry(path.to_lowercase()).or_insert_with(|| win::sha256_file(path).unwrap_or_default()).clone();
            if !h.is_empty() {
                r = r.d("SHA-256", h);
            }
        }
        r.path = Some(path.to_string());
        r
    }
    /// Deep scan: read the signature and hash of many files at once, on 3 threads.
    fn warm(&mut self, mut paths: Vec<String>) {
        paths.sort_by_key(|p| p.to_lowercase());
        paths.dedup_by_key(|p| p.to_lowercase());
        let next = std::sync::atomic::AtomicUsize::new(0);
        let out = Mutex::new(vec![]);
        {
            let me = &*self;
            std::thread::scope(|sc| {
                for _ in 0..3 {
                    sc.spawn(|| {
                        while let Some(p) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
                            if me.stopping() {
                                return;
                            }
                            me.now(p);
                            win::signature_cached(p);
                            let h = win::sha256_file(p).unwrap_or_default();
                            out.lock().unwrap_or_else(|e| e.into_inner()).push((p.to_lowercase(), h));
                        }
                    });
                }
            });
        }
        self.hashes.extend(out.into_inner().unwrap_or_else(|e| e.into_inner()));
    }
    /// Command line and event tree of a running process (deep scan only).
    fn process(&self, mut r: InspectRow, pid: u32, table: &HashMap<u32, silent::Node>) -> InspectRow {
        r = r.d("Process ID", pid.to_string());
        if self.deep {
            if let Some(c) = reg::command_line(pid) {
                r = r.d("Command line", clip(&c, 700));
            }
            if let Some(me) = table.get(&pid) {
                r = r.d("Event tree", tree_of(table, me));
            }
        }
        r
    }
}

/// Small builder so each page reads like a list.
trait RowExt {
    fn d(self, k: &str, v: impl Into<String>) -> Self;
}
impl RowExt for InspectRow {
    fn d(mut self, k: &str, v: impl Into<String>) -> Self {
        let v = v.into();
        if !v.is_empty() {
            self.details.push((k.into(), v));
        }
        self
    }
}

fn row(group: &str, flag: u8, title: impl Into<String>, sub: impl Into<String>, status: impl Into<String>) -> InspectRow {
    InspectRow { title: title.into(), sub: sub.into(), status: status.into(), group: group.into(), flag, details: vec![], path: None, app: None }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// The process table in a fixed order, so rows never jump around when a page is read again.
fn in_order<T>(table: &HashMap<u32, T>) -> Vec<&T> {
    let mut v: Vec<_> = table.iter().collect();
    v.sort_by_key(|(pid, _)| **pid);
    v.into_iter().map(|(_, n)| n).collect()
}

fn tree_of(table: &HashMap<u32, silent::Node>, me: &silent::Node) -> String {
    let mut t: Vec<String> = silent::chain(table, me.pid, me.ppid).into_iter().rev().map(|n| n.name).collect();
    t.push(me.name.clone());
    t.join("  ›  ")
}

/// How much a program itself is suspicious: (flag, words).
fn program_flag(path: &str) -> (u8, Vec<&'static str>) {
    let mut w = vec![];
    if std::env::current_exe().is_ok_and(|me| me.to_string_lossy().eq_ignore_ascii_case(path)) {
        return (0, vec!["ANGEL itself"]);
    }
    let fake = detect::fake_system_name(path);
    let risky = detect::risky_location(path).is_some();
    let unsigned = !detect::protected_location(path) && !win::signature_cached(path).trusted(path);
    if fake {
        w.push("fake system name");
    }
    if unsigned {
        w.push("not signed");
    }
    if risky {
        w.push("unusual folder");
    }
    let flag = if fake || (risky && unsigned) {
        2
    } else if unsigned || risky {
        1
    } else {
        0
    };
    (flag, w)
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

fn build(sh: &Arc<Shared>, topic: &str, deep: bool) -> Inspection {
    let mut l = Look { sh, topic, deep, rows: vec![], hashes: HashMap::new() };
    let summary = match topic {
        "ports" => ports_page(&mut l),
        "remote_desktop" => remote_page(&mut l),
        "persistence" => persistence_page(&mut l),
        "silent_exec" => scripts_page(&mut l),
        "accounts" => accounts_page(&mut l),
        "extensions" => extensions_page(&mut l),
        "browser_debug" => doors_page(&mut l),
        "network" => network_page(&mut l),
        "dns_proxy" => dns_page(&mut l),
        "tokens" => stores_page(&mut l, stores::Kind::Token),
        "wallet_files" => stores_page(&mut l, stores::Kind::Wallet),
        "clipboard" => clipboard_page(&mut l),
        _ => String::new(),
    };
    let mut rows = l.rows;
    if topic != "silent_exec" {
        rows.sort_by(|a, b| b.flag.cmp(&a.flag)); // stable: each page keeps its own order inside
    }
    Inspection { summary, rows, ..Default::default() }
}

// ------------------------------------------------------------------------------- backdoor ports

fn ports_page(l: &mut Look) -> String {
    const NET: &str = "Open to the network";
    const PC: &str = "This PC only";
    let table = silent::table();
    let mut temp: BTreeMap<(String, bool), (Vec<u16>, u32)> = BTreeMap::new(); // temporary UDP ports of one program
    let mut done = HashSet::new();
    let mut open = 0;
    for c in net::tcp(true).into_iter().chain(net::udp()) {
        let local_only = c.local.is_loopback();
        if !done.insert((c.pid, c.lport, c.udp, local_only)) {
            continue; // the same door on IPv4 and IPv6
        }
        open += usize::from(!local_only);
        let group = if local_only { PC } else { NET };
        let proto = if c.udp { "UDP" } else { "TCP" };
        let Some(path) = win::process_path(c.pid) else {
            l.add(row(group, 0, format!("{proto} {}", c.lport), format!("Windows itself (pid {})", c.pid), "normal").d("Listens on", c.local.to_string()));
            continue;
        };
        if ports::temporary(c.udp, c.lport) {
            let e = temp.entry((path, local_only)).or_insert((vec![], c.pid));
            e.0.push(c.lport);
            continue;
        }
        let known = detect::backdoor_port(c.lport);
        let (mut flag, mut why) = program_flag(&path);
        if ports::everyday_udp(c.udp, c.lport, win::signature_cached(&path).trusted(&path), detect::fake_system_name(&path), detect::risky_location(&path)) {
            (flag, why) = (0, vec![]);
        }
        if let Some(k) = known {
            why.push(k);
            flag = if flag > 0 { 2 } else { 1 };
        }
        if local_only {
            // nobody outside can reach it: a signed program is fine in any folder
            flag = if known.is_none() && win::signature_cached(&path).trusted(&path) { 0 } else { flag.min(1) };
        }
        let status = if why.is_empty() { "normal".into() } else { why.join(", ") };
        let r = row(group, flag, format!("{proto} {} · {}", c.lport, win::file_name(&path)), if local_only { "only this PC can reach it" } else { "the network can reach it" }, status).d("Listens on", format!("{}:{}", c.local, c.lport));
        let r = l.process(r, c.pid, &table);
        let r = l.file(r, &path);
        l.add(r);
    }
    for ((path, local_only), (mut p, pid)) in temp {
        p.sort_unstable();
        let (mut flag, why) = program_flag(&path);
        let calm = ports::everyday_udp(true, p[0], win::signature_cached(&path).trusted(&path), detect::fake_system_name(&path), detect::risky_location(&path));
        if calm {
            flag = 0;
        }
        let nums: Vec<String> = p.iter().take(60).map(|x| x.to_string()).collect();
        let r = row(if local_only { PC } else { NET }, if local_only { flag.min(1) } else { flag }, format!("UDP · {}", win::file_name(&path)), plural(p.len(), "temporary port"), if calm || why.is_empty() { "normal: calls, video, HTTP/3".into() } else { why.join(", ") })
            .d("Ports now", nums.join(", "));
        let r = l.process(r, pid, &table);
        let r = l.file(r, &path);
        l.add(r);
    }
    if l.deep {
        // programs dialling OUT to a port backdoors use
        for c in net::tcp(false) {
            if c.state != net::ESTABLISHED || c.remote.is_loopback() || !netwatch::BAD_PORTS.contains(&c.rport) {
                continue;
            }
            let path = win::process_path(c.pid).unwrap_or_default();
            let r = row("Calling out", 2, format!("{} → port {}", win::file_name(&path), c.rport), c.remote.to_string(), "a port backdoors call home to");
            let r = l.process(r, c.pid, &table);
            let r = if path.is_empty() { r } else { l.file(r, &path) };
            l.add(r);
        }
    }
    format!("{} open to the network", plural(open, "port"))
}

// ------------------------------------------------------------------------------- remote desktop

fn remote_page(l: &mut Look) -> String {
    use reg::{HKLM, HKU};
    let table = silent::table();
    // 1. connected right now
    let sessions = remote::rdp_sessions();
    for s in &sessions {
        l.add(row("Connected now", 2, format!("{} is connected", s.user), format!("from {} ({})", if s.client.is_empty() { "?" } else { &s.client }, s.address), "someone controls this PC").d("Session", s.id.to_string()));
    }
    // 2. remote-control programs running, and who they talk to
    let mut talks: HashMap<u32, Vec<String>> = HashMap::new();
    for c in net::tcp(false) {
        if c.state == net::ESTABLISHED && !c.remote.is_loopback() {
            talks.entry(c.pid).or_default().push(format!("{}:{}", c.remote, c.rport));
        }
    }
    let mut have: HashSet<String> = HashSet::new();
    let mut running = 0;
    let mut by_path: BTreeMap<String, (&'static str, Vec<u32>)> = BTreeMap::new();
    for p in in_order(&table) {
        if let (Some(tool), Some(path)) = (detect::remote_tool(&p.name), p.path.clone()) {
            by_path.entry(path).or_insert((tool, vec![])).1.push(p.pid);
        }
    }
    for (path, (tool, mut pids)) in by_path {
        pids.sort_unstable();
        running += 1;
        have.insert(path.to_lowercase());
        let conns: Vec<String> = pids.iter().flat_map(|p| talks.get(p).cloned().unwrap_or_default()).collect();
        let (pf, why) = program_flag(&path);
        let status = if pf > 0 { format!("can control this PC, {}", why.join(", ")) } else { "can control this PC".into() };
        let r = row("Running now", if pf > 0 { 2 } else { 1 }, tool, if conns.is_empty() { "running, no connection open".into() } else { format!("running, {} open", plural(conns.len(), "connection")) }, status).d("Connected to", conns.join("\n"));
        let r = l.process(r, pids[0], &table);
        let r = l.file(r, &path);
        l.add(r);
    }
    // 3. installed: starts by itself / listed in Windows
    let mut cache = persistence::TaskCache::new();
    for e in persistence::collect(&mut cache).into_values() {
        let Some(tool) = detect::remote_tool(&win::file_name(&e.target)) else { continue };
        let live = have.contains(&e.target.to_lowercase());
        have.insert(e.target.to_lowercase());
        let r = row("Installed", 1, tool, format!("{}: {}", kind_words(e.kind).1, e.name), if live { "starts by itself, running" } else { "starts by itself" }).d("Where", e.place.clone()).d("Runs", clip(&e.cmd, 400));
        let r = if Path::new(&e.target).exists() { l.file(r, &e.target) } else { r.d("File", format!("{} (missing)", e.target)) };
        l.add(r);
    }
    let un = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut places = vec![(HKLM, un.to_string()), (HKLM, un.replacen("Software\\", "Software\\WOW6432Node\\", 1))];
    places.extend(reg::user_hives().into_iter().map(|(sid, _)| (HKU, format!(r"{sid}\{un}"))));
    for (root, p) in places {
        let Some(k) = reg::open(root, &p) else { continue };
        for s in k.subkeys() {
            let Some(a) = k.sub(&s) else { continue };
            let text = |v: &str| a.get(v).map(|x| x.text()).unwrap_or_default();
            let name = text("DisplayName");
            // "Chrome Remote Desktop Host" -> compare without spaces, like the program names
            let Some(tool) = detect::remote_tool(&name.replace(' ', "")).or(name.contains("Chrome Remote Desktop").then_some("Chrome Remote Desktop")) else { continue };
            l.add(row("Installed", 1, tool, name.clone(), "installed").d("Version", text("DisplayVersion")).d("Maker", text("Publisher")).d("Installed on", text("InstallDate")).d("Folder", text("InstallLocation")));
        }
    }
    // 4. Windows' own remote doors
    let st = accounts::snapshot();
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    let num = |p: &str, v: &str| reg::get(HKLM, p, v).and_then(|x| x.num());
    let set = "Windows settings";
    l.add(row(set, u8::from(st.rdp_on), "Remote Desktop (RDP)", format!("port {}", st.rdp_port), if st.rdp_on { "ON: this PC accepts connections" } else { "off" }));
    if st.rdp_on {
        l.add(row(set, if st.nla { 0 } else { 2 }, "Sign-in check before the screen (NLA)", "", if st.nla { "on" } else { "OFF: anyone reaches the sign-in screen" }));
        let clip_off = num(&format!(r"{ts}\WinStations\RDP-Tcp"), "fDisableClip") == Some(1) || num(r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fDisableClip") == Some(1);
        l.add(row(set, u8::from(!clip_off), "Clipboard shared with the remote side", "copy / paste crosses over", if clip_off { "off" } else { "ON: a remote session can read what you copy" }));
    }
    let ra = num(r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp") == Some(1);
    l.add(row(set, 0, "Remote Assistance", "help invitations", if ra { "allowed (Windows default)" } else { "off" }));
    for u in &st.rdp_users {
        l.add(row(set, 1, u.clone(), "Remote Desktop Users group", "may sign in from outside"));
    }
    // 5. deep: portable copies nobody installed
    if l.deep {
        let mut roots: Vec<(std::path::PathBuf, u32)> = vec![(r"C:\Program Files".into(), 3), (r"C:\Program Files (x86)".into(), 3), (r"C:\ProgramData".into(), 3), (r"C:\Users\Public".into(), 4), (r"C:\Windows\Temp".into(), 3)];
        for p in reg::profiles() {
            for (s, d) in [("Downloads", 4), ("Desktop", 4), ("Documents", 3), (r"AppData\Local", 4), (r"AppData\Roaming", 4)] {
                roots.push((Path::new(&p).join(s), d));
            }
        }
        let hits = Mutex::new(vec![]);
        {
            let l = &*l;
            stores::walk(roots, Duration::from_secs(120), || l.stopping(), |d| l.now(d), |e| {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.to_lowercase().ends_with(".exe") {
                    return;
                }
                if let Some(tool) = detect::remote_tool(&name) {
                    hits.lock().unwrap_or_else(|e| e.into_inner()).push((e.path().to_string_lossy().to_string(), name, tool));
                }
            });
        }
        let mut hits = hits.into_inner().unwrap_or_else(|e| e.into_inner());
        hits.sort();
        for (full, name, tool) in hits {
            if !have.insert(full.to_lowercase()) {
                continue;
            }
            let (pf, why) = program_flag(&full);
            let r = row("Files on disk", pf.max(1), tool, name, if why.is_empty() { "not running".to_string() } else { format!("not running, {}", why.join(", ")) });
            let r = l.file(r, &full);
            l.add(r);
        }
    }
    format!("{} connected · {} running · RDP {}", sessions.len(), plural(running, "remote tool"), if st.rdp_on { "ON" } else { "off" })
}

// ------------------------------------------------------------------------------- persistence

/// (filter chip, one word)
fn kind_words(k: persistence::Kind) -> (&'static str, &'static str) {
    use persistence::Kind::*;
    match k {
        RunKey => ("At sign-in", "Sign-in entry"),
        Startup => ("At sign-in", "Startup folder"),
        Task => ("Scheduled tasks", "Scheduled task"),
        Service => ("Services", "Service"),
        Driver => ("Drivers", "Driver"),
        Winlogon => ("Windows hooks", "Sign-in hook"),
        AppInit => ("Windows hooks", "DLL in every program"),
        Ifeo => ("Windows hooks", "Program hijack"),
        SilentExit => ("Windows hooks", "Hidden launcher"),
        HiddenTask => ("Windows hooks", "Hidden task"),
    }
}

fn persistence_page(l: &mut Look) -> String {
    use persistence::Kind;
    let live: HashSet<String> = silent::table().into_values().filter_map(|n| n.path).map(|p| p.to_lowercase()).collect();
    let mut cache = persistence::TaskCache::new();
    let all = persistence::collect(&mut cache);
    let (mut running, total) = (0, all.len());
    let mut order: Vec<&persistence::Entry> = all.values().collect();
    if l.deep {
        l.warm(order.iter().filter(|e| Path::new(&e.target).is_file()).map(|e| e.target.clone()).collect());
    }
    order.sort_by_key(|e| (kind_words(e.kind).0 != "At sign-in", kind_words(e.kind).0, e.name.to_lowercase(), e.target.to_lowercase(), e.cmd.clone()));
    for e in order {
        if l.stopping() {
            break;
        }
        let exists = !e.target.is_empty() && Path::new(&e.target).exists();
        let on = live.contains(&e.target.to_lowercase());
        running += usize::from(on);
        let hook = matches!(e.kind, Kind::Winlogon | Kind::AppInit | Kind::Ifeo | Kind::SilentExit | Kind::HiddenTask);
        let mut why = String::new();
        let mut flag = 0;
        if hook {
            if let Some(a) = persistence::judge(e, false) {
                flag = match a.severity {
                    Severity::Critical => 2,
                    Severity::High => 1,
                    Severity::Medium => 0,
                };
                why = a.detail.split("Why it matters: ").nth(1).and_then(|w| w.split(". If you did not").next()).unwrap_or("").trim_end_matches('.').to_string();
            }
        } else if l.deep || !detect::protected_location(&e.target) || detect::script_risk(&e.cmd).is_some() {
            // the watcher's own judgement
            let trusted = exists && win::signature_cached(&e.target).trusted(&e.target);
            let (crit, r) = persistence::reasons(e, exists, trusted);
            flag = if crit { 2 } else { u8::from(!r.is_empty()) };
            why = r.join("; ");
        }
        let (group, word) = kind_words(e.kind);
        let mut state = vec![if on { "running now" } else { "starts by itself" }];
        if e.hidden {
            state.push("marked hidden");
        }
        let status = if why.is_empty() { state.join(", ") } else { format!("{}: {why}", state.join(", ")) };
        let prog = win::file_name(&e.target);
        let r = row(group, flag, e.name.trim_start_matches('\\').to_string(), if prog.is_empty() { word.to_string() } else { format!("{word} · {prog}") }, status).d("Kind", word).d("Where", e.place.clone()).d("Runs", clip(&e.cmd, 600)).d("Why", why);
        let r = if exists { l.file(r, &e.target) } else if e.target.is_empty() { r } else { r.d("File", format!("{} (missing)", e.target)) };
        l.add(r);
    }
    format!("{} start by themselves · {running} running now", plural(total, "thing"))
}

// ------------------------------------------------------------------------------- silent scripts

/// One script session: the app that started it, why, and the command.
fn script_row(e: &angel_core::proto::ScriptEvent, group: &str) -> InspectRow {
    let (flag, status) = match e.verdict {
        2 => (2, "alerted"),
        1 => (0, "explained, no alert"),
        _ if !silent::is_watched(&e.program) => (0, "listed"),
        _ => (0, "normal"),
    };
    let time = e.time.get(11..19).unwrap_or("");
    let day = e.time.get(5..10).unwrap_or("");
    let private = starter::private_shell(&e.cmd);
    let what = match &e.inner {
        _ if private => "a Claude shell".to_string(),
        Some(_) => "a command".to_string(),
        None => starter::what(&e.program, &e.cmd, e.decoded.is_some()),
    };
    let short = starter::short(&e.cmd);
    let cmd = clip(e.inner.as_deref().or(e.decoded.as_deref().map(str::trim)).unwrap_or(&short), 200).replace(['\r', '\n'], " ");
    let mut r = row(group, flag, e.program.clone(), cmd, status)
        .d("Started by", format!("{}{}", e.app, e.app_path.as_ref().map(|p| format!("\n{p}")).unwrap_or_default()))
        .d("Why it runs", e.reason.clone())
        .d("What it runs", what.clone())
        .d("Command", e.inner.clone().unwrap_or_default())
        .d(if e.inner.is_some() { "Full command line" } else { "Command" }, e.cmd.clone())
        .d("What it really says", e.decoded.clone().unwrap_or_default())
        .d("ANGEL's decision", e.why.clone())
        .d("When", format!("{}  {time}", e.time.get(0..10).unwrap_or("")).trim())
        .d("Event tree", e.tree.join("  ›  "))
        .d("Process ID", e.pid.to_string());
    // the ones saved by an older ANGEL have no app written down
    let app = if e.app.is_empty() { e.tree.iter().rev().nth(1).cloned().unwrap_or_default() } else { e.app.clone() };
    let why = if e.verdict == 2 { format!("ALERTED: {}", e.why) } else { format!("Runs {what}{}{}", if e.reason.is_empty() { "" } else { " · " }, e.reason) };
    r.app = Some(angel_core::proto::RowApp { name: app, icon: e.app_path.clone(), why, when: format!("{day} {time}").trim().to_string() });
    r
}

/// What starts by itself on this PC, to explain a session that Windows or a closed program started.
/// Read at most once a minute. -> (words, command in small letters)
fn autostarts() -> Vec<(String, String)> {
    static LAST: Mutex<Option<(Instant, Vec<(String, String)>)>> = Mutex::new(None);
    let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().is_none_or(|x| x.0.elapsed() > Duration::from_secs(60)) {
        let mut cache = persistence::TaskCache::new();
        let v = persistence::collect(&mut cache)
            .into_values()
            .filter(|e| !matches!(e.kind, persistence::Kind::Driver))
            .map(|e| {
                let mut text = e.cmd.clone();
                if e.kind == persistence::Kind::Startup {
                    // a shortcut or small script in the Startup folder: what it starts is written inside
                    let p = Path::new(&e.place).join(&e.name);
                    if std::fs::metadata(&p).is_ok_and(|m| m.len() < 65_536) {
                        let b = std::fs::read(&p).unwrap_or_default();
                        text.push_str(&String::from_utf8_lossy(&b));
                        for from in [0, 1] {
                            let w: Vec<u16> = b.get(from..).unwrap_or_default().chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                            text.push_str(&String::from_utf16_lossy(&w));
                        }
                    }
                }
                (format!("{} \"{}\"", kind_words(e.kind).1, e.name), text.replace('/', "\\").to_lowercase())
            })
            .collect();
        *g = Some((Instant::now(), v));
    }
    g.as_ref().map(|x| x.1.clone()).unwrap_or_default()
}

/// "4 min", "2 h 10 min", "3 days"
fn age_words(born: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let s = now.saturating_sub((born / 10_000_000).saturating_sub(11_644_473_600));
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        3600..=86_399 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

fn scripts_page(l: &mut Look) -> String {
    let evs: Vec<_> = l.sh.scripts.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().cloned().collect();
    // running right now, judged with their whole tree (completed with what was written down at their start)
    let table = silent::table();
    let claude = table.values().filter(|n| n.name.eq_ignore_ascii_case("claude.exe")).filter_map(|n| n.path.clone()).find(|p| matches!(win::signature_cached(p), win::Sig::Valid(s) if s == "Anthropic, PBC"));
    let cmds: HashMap<u32, String> = table.values().filter_map(|n| Some((n.pid, starter::short(&reg::command_line(n.pid)?)))).collect();
    let same_as_parent = |n: &silent::Node| table.get(&n.ppid).is_some_and(|p| p.name.eq_ignore_ascii_case(&n.name)) && cmds.contains_key(&n.pid) && cmds.get(&n.pid) == cmds.get(&n.ppid);
    let mut apps = HashSet::new();
    let mut live = vec![];
    for p in in_order(&table).into_iter().filter(|p| silent::is_watched(&p.name) || starter::is_session(&p.name)) {
        // Git's bash starts itself a second time with the same command: one line is enough
        if same_as_parent(p) {
            continue;
        }
        let Some(cmd) = reg::command_line(p.pid) else { continue };
        let born = win::process_started(p.pid).unwrap_or(0);
        let ch = l.sh.origins.lock().unwrap_or_else(|e| e.into_inner()).complete(p.pid, silent::chain(&table, p.pid, p.ppid), win::process_started);
        let (_, mut ev) = silent::study(&ch, p.pid, p.ppid, 0, &p.name, &cmd);
        ev.time.clear();
        let mut guessed = false;
        let by = starter::app_of(&ch, starter::genuine);
        if !matches!(by, starter::App::Program(_)) {
            // nobody visible stands behind it: does it start by itself?
            let mut auto = None;
            if let Some(f) = starter::script_file(&cmd).map(|f| f.replace('/', "\\").to_lowercase()).filter(|f| f.contains('\\')) {
                if let Some((words, _)) = autostarts().into_iter().find(|a| a.1.contains(&f)) {
                    auto = Some(format!("It starts by itself with Windows: {words}"));
                }
            }
            if by == starter::App::Unknown {
                if let Some((name, icon, why)) = starter::guess(&cmd, claude.as_deref()) {
                    guessed = true;
                    ev.app = name;
                    ev.app_path = icon;
                    ev.reason = why;
                }
            }
            if let Some(a) = auto {
                ev.reason = a;
            }
        }
        apps.insert(ev.app.clone());
        let mut r = script_row(&ev, "Running now");
        if guessed {
            // nobody saw who started it: say what it belongs to, not who ran it
            r.details[0].0 = "Belongs to (its starter already closed)".into();
        }
        // what runs inside it right now
        let mut inside = vec![];
        let mut todo = vec![p.pid];
        while let Some(x) = todo.pop() {
            for k in in_order(&table).into_iter().filter(|k| k.ppid == x && k.pid != x && win::process_started(k.pid).is_some_and(|t| t >= born)) {
                if same_as_parent(k) {
                    todo.push(k.pid);
                } else if inside.len() < 6 && !k.name.eq_ignore_ascii_case("conhost.exe") {
                    let c = cmds.get(&k.pid).map(String::as_str).unwrap_or_default();
                    inside.push(clip(&format!("{}  {}", k.name, starter::inner(c).as_deref().unwrap_or(c)), 300));
                }
            }
        }
        if starter::private_shell(&ev.cmd) {
            r.sub = if inside.is_empty() { "ready, nothing running in it".into() } else { clip(&inside.join("  +  "), 200).replace(['\r', '\n'], " ") };
        }
        r = r.d("Running inside it now", inside.join("\n"));
        if let Some(a) = r.app.as_mut() {
            a.when = age_words(born);
        }
        if let Some(path) = p.path.clone() {
            r = l.file(r, &path);
        }
        live.push((ev.app.clone(), born, r));
    }
    // one app's sessions stay together, the newest first
    live.sort_by(|a, b| b.2.flag.cmp(&a.2.flag).then(a.0.to_lowercase().cmp(&b.0.to_lowercase())).then(b.1.cmp(&a.1)));
    let now = live.len();
    l.rows.extend(live.into_iter().map(|x| x.2));
    for e in &evs {
        l.add(script_row(e, ["Normal", "Explained", "Alerted"][e.verdict.min(2) as usize]));
    }
    if l.deep {
        // dangerous lines somebody typed or pasted into PowerShell before ANGEL was watching
        for p in reg::profiles() {
            let f = Path::new(&p).join(r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
            let full = f.to_string_lossy().to_string();
            l.now(&full);
            let Ok(b) = std::fs::read(&f) else { continue };
            for (i, line) in String::from_utf8_lossy(&b).lines().enumerate() {
                let mut why = detect::script_text_risk(line);
                if let Some(t) = detect::decode_encoded(line) {
                    why.extend(detect::script_text_risk(&t));
                }
                if !why.is_empty() {
                    let mut r = row("PowerShell history", 1, clip(line.trim(), 120), format!("line {}", i + 1), why.join(", ")).d("Command", clip(line, 1500)).d("Why", why.join("; "));
                    r.path = Some(full.clone());
                    l.add(r);
                }
            }
        }
    }
    let n = |v: u8| evs.iter().filter(|e| e.verdict == v).count();
    format!("{now} running now, from {} · {} alerted · {} explained · {} normal", plural(apps.len(), "app"), n(2), n(1), n(0))
}

// ------------------------------------------------------------------------------- the others

fn accounts_page(l: &mut Look) -> String {
    let s = accounts::snapshot();
    for (u, (rid, on)) in &s.users {
        let who = accounts::who(&s, u);
        let tags = who.split_once("  (").map(|x| x.1.trim_end_matches(')').to_string()).unwrap_or_default();
        let flag = if *on && (s.hidden.contains(u) || u.ends_with('$')) {
            2
        } else {
            u8::from(*on && matches!(rid, 500 | 501))
        };
        l.add(row("Accounts", flag, u.clone(), tags, if *on { "can sign in" } else { "disabled" }).d("Account number (RID)", rid.to_string()));
    }
    for a in &s.admins {
        l.add(row("Administrators", 0, a.clone(), "full control of this PC", "administrator"));
    }
    let set = "Remote access";
    l.add(row(set, u8::from(s.rdp_on), "Remote Desktop", format!("port {}", s.rdp_port), if s.rdp_on { "ON" } else { "off" }));
    l.add(row(set, u8::from(s.token_filter_off), "Full admin rights over the network", "LocalAccountTokenFilterPolicy", if s.token_filter_off { "UNLOCKED" } else { "off" }));
    l.add(row(set, if s.blank_pw_remote { 2 } else { 0 }, "Accounts with no password from outside", "LimitBlankPasswordUse", if s.blank_pw_remote { "ALLOWED" } else { "blocked" }));
    for u in &s.rdp_users {
        l.add(row(set, 1, u.clone(), "Remote Desktop Users group", "may sign in from outside"));
    }
    format!("{} · {}", plural(s.users.len(), "account"), plural(s.admins.len(), "administrator"))
}

fn extensions_page(l: &mut Look) -> String {
    for (k, place) in extensions::forced() {
        // "HKU\\<user>\\<user>\\Software": the user is written twice in the key name
        let mut parts: Vec<&str> = place.split('\\').collect();
        parts.dedup();
        let place = parts.join("\\");
        l.add(row("Forced in", 2, k.rsplit('|').next().unwrap_or("").split(';').next().unwrap_or("").to_string(), place.clone(), "a policy forces this add-on in").d("Where", place));
    }
    let all = extensions::collect();
    let n = all.len();
    for x in all.into_values() {
        let strong: Vec<&str> = x.perms.iter().map(|p| p.as_str()).filter(|p| extensions::STRONG.iter().any(|s| s.eq_ignore_ascii_case(p))).collect();
        let status = match (x.all_sites, strong.is_empty()) {
            (true, false) => "reads every site, strong rights",
            (true, true) => "reads every site",
            (false, false) => "strong rights",
            _ => "no dangerous rights",
        };
        let group = x.browser.split(" (").next().unwrap_or("").to_string();
        let mut r = row(&group, u8::from(x.all_sites && !strong.is_empty()), x.name.clone(), x.browser.clone(), status).d("ID", x.id.clone()).d("Strong rights", strong.join(", ")).d("All rights", clip(&x.perms.join(", "), 600)).d("Folder", x.dir.to_string_lossy());
        r.path = Some(x.dir.to_string_lossy().to_string());
        l.add(r);
    }
    format!("{} installed", plural(n, "add-on"))
}

fn doors_page(l: &mut Look) -> String {
    let table = silent::table();
    let ps = procs::snapshot();
    let doors = cdp::open_doors(&net::tcp(true), &ps);
    for (port, pid) in &doors {
        let path = win::process_path(*pid).unwrap_or_default();
        let empty = ownprofile::empty_browser(*pid);
        let (flag, sub) = if empty { (0, "an app's own empty browser: none of your logins in it") } else { (2, "any program here can read your logins") };
        let r = row("Open doors", flag, format!("{} · port {port}", win::file_name(&path)), sub, "debug door OPEN");
        let r = l.process(r, *pid, &table);
        let r = if path.is_empty() { r } else { l.file(r, &path) };
        l.add(r);
    }
    let mut readers = 0;
    for c in net::tcp(false).iter().filter(|c| cdp::is_cdp_client(c, &doors, &ps)) {
        let path = win::process_path(c.pid).unwrap_or_default();
        readers += 1;
        let empty = ownprofile::empty_browser(doors[&c.rport]);
        let r = row("Reading now", if empty { 0 } else { 2 }, win::file_name(&path), format!("connected to port {}", c.rport), if empty { "driving an empty browser" } else { "reading the browser's logins" });
        let r = l.process(r, c.pid, &table);
        let r = if path.is_empty() { r } else { l.file(r, &path) };
        l.add(r);
    }
    let mut seen = HashSet::new();
    for p in in_order(&ps).into_iter().filter(|p| cdp::is_browser(&ps, p.pid) && !p.name.to_lowercase().starts_with("angel")) {
        let Some(path) = win::process_path(p.pid) else { continue };
        if !seen.insert(path.to_lowercase()) || doors.values().any(|d| win::process_path(*d).as_deref() == Some(path.as_str())) {
            continue;
        }
        let r = row("Browsers", 0, p.name.clone(), "running", "debug door closed");
        let r = l.file(r, &path);
        l.add(r);
    }
    format!("{} · {} reading", plural(doors.len(), "open door"), plural(readers, "program"))
}

fn network_page(l: &mut Look) -> String {
    let table = silent::table();
    let mut by: BTreeMap<String, (u32, BTreeMap<String, u32>, bool)> = BTreeMap::new();
    let mut n = 0;
    for c in net::tcp(false) {
        if c.state != net::ESTABLISHED || !(netwatch::public_ip(c.remote) || (l.deep && !c.remote.is_loopback())) {
            continue;
        }
        n += 1;
        let path = win::process_path(c.pid).unwrap_or_else(|| format!("pid {}", c.pid));
        let e = by.entry(path).or_insert((c.pid, BTreeMap::new(), false));
        *e.1.entry(format!("{}:{}", c.remote, c.rport)).or_default() += 1;
        e.2 |= netwatch::BAD_PORTS.contains(&c.rport);
    }
    let programs = by.len();
    for (path, (pid, to, bad)) in by {
        let real = path.contains('\\');
        let (mut flag, mut why) = if real { program_flag(&path) } else { (0, vec![]) };
        // a signed app in AppData (Comet, Discord ...) talking to the internet is everyday
        if flag == 1 && real && win::signature_cached(&path).trusted(&path) {
            (flag, why) = (0, vec![]);
        }
        if bad {
            flag = 2;
            why.push("a port backdoors call home to");
        }
        let list: Vec<String> = to.iter().map(|(a, n)| if *n > 1 { format!("{a}  ×{n}") } else { a.clone() }).collect();
        let r = row("Connected now", flag, win::file_name(&path), plural(to.len(), "address").replace("addresss", "addresses"), if why.is_empty() { "normal".into() } else { why.join(", ") }).d("Talks to", clip(&list.join("\n"), 1500));
        let r = l.process(r, pid, &table);
        let r = if real { l.file(r, &path) } else { r };
        l.add(r);
    }
    format!("{} · {}", plural(programs, "program"), plural(n, "connection"))
}

fn dns_page(l: &mut Look) -> String {
    let s = dns::snapshot();
    for h in &s.hosts {
        let (ip, names) = h.split_once(' ').unwrap_or(("", h));
        // 0.x.x.x goes nowhere: people block sites with it
        let blocks = ip.starts_with("0.") || ip == "::1" || ip == "::" || ip.starts_with("127.");
        let out = ip.parse().map_or(true, netwatch::public_ip);
        let (flag, st) = if blocks { (0, "blocked / this PC") } else if out { (2, "sent to another server") } else { (1, "sent to your local network") };
        l.add(row("Hosts file", flag, names, format!("goes to {ip}"), st));
    }
    for (k, v) in &s.dns {
        l.add(row("DNS servers", 1, v.clone(), "set by hand, not by your router", "check it is yours").d("Where", format!("HKLM\\{k}")));
    }
    for (sid, v) in &s.proxy {
        let mut p = v.split('|');
        let (on, server, pac) = (p.next().unwrap_or(""), p.next().unwrap_or(""), p.next().unwrap_or(""));
        l.add(row("Proxy", if on == "on" || !pac.is_empty() { 2 } else { 0 }, if pac.is_empty() { server } else { pac }, "all web traffic goes through it", if on == "on" || !pac.is_empty() { "ON" } else { "off" }).d("User", sid.clone()));
    }
    for r in &s.roots {
        let (place, thumb) = r.split_once('|').unwrap_or(("", r));
        l.add(row("Root certificates", 0, thumb, if place == "HKLM" { "trusted for the whole PC" } else { "trusted for one user" }, "trusted").d("Where", place));
    }
    format!("{} · {} · {}", plural(s.hosts.len(), "hosts line"), plural(s.dns.len(), "DNS setting"), if s.proxy.is_empty() { "no proxy".into() } else { plural(s.proxy.len(), "proxy setting") })
}

fn stores_page(l: &mut Look, kind: stores::Kind) -> String {
    let table = silent::table();
    let mut n = 0;
    for p in in_order(&table) {
        let (Some(path), Some(cmd)) = (p.path.clone(), reg::command_line(p.pid)) else { continue };
        if let Some((what, sev)) = stores::judge_cmd(kind, &path, &cmd) {
            n += 1;
            let r = row("Touching them now", if sev == Severity::Critical { 2 } else { 1 }, p.name.clone(), format!("names {what}"), "a stranger program").d("Command line", clip(&cmd, 700));
            let r = l.file(r, &path);
            l.add(r);
        }
    }
    if !l.deep {
        return format!("{} touching them now · Deep scan looks for stolen copies", plural(n, "program"));
    }
    let (found, files, all) = {
        let l = &*l;
        stores::scan_copies(kind, Duration::from_secs(120), || l.stopping(), |d| l.now(d))
    };
    // a complete browser profile is an app's own; loose files are what a thief leaves behind
    let mut profiles: std::collections::BTreeMap<std::path::PathBuf, Vec<&str>> = Default::default();
    let mut loose = vec![];
    for (p, what) in &found {
        match stores::whole_profile(p) {
            Some(root) => profiles.entry(root).or_default().push(what),
            None => loose.push((p, what)),
        }
    }
    for (root, mut whats) in profiles.clone() {
        whats.sort();
        whats.dedup();
        let full = root.to_string_lossy().to_string();
        let mut r = row("Whole browser profiles", 1, win::file_name(&full), full.clone(), "an app's own browser profile: is the app yours?").d("Folder", full.clone()).d("Holds", whats.join(", "));
        r.path = Some(full);
        l.add(r);
    }
    for (p, what) in &loose {
        let mut r = row("Copies", 2, win::file_name(p), p.clone(), format!("looks like a copy of {what}")).d("File", p.to_string()).d("File created", win::file_age(p).unwrap_or_default());
        r.path = Some(p.to_string());
        l.add(r);
    }
    format!("{} found · {} · {files} files looked at{}", plural(loose.len(), "loose copy").replace("copys", "copies"), plural(profiles.len(), "app profile"), if all { "" } else { " (stopped after 2 minutes)" })
}

fn clipboard_page(l: &mut Look) -> String {
    let on = l.sh.module_on("clipboard");
    let tray = l.sh.ui_connected.load(Ordering::Relaxed);
    l.add(row("Watcher", u8::from(on && !tray), "Clipboard guard", "runs in ANGEL's tray icon, checks every copy", if !on { "switched off" } else if tray { "watching" } else { "the tray app is not running" }));
    "Catches a wallet address or IBAN swapped after you copy it".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_flags() {
        assert_eq!(program_flag(r"C:\Windows\System32\cmd.exe").0, 0);
        // unsigned + Temp
        assert_eq!(program_flag(r"C:\Users\a\AppData\Local\Temp\nope.exe").0, 2);
        assert_eq!(program_flag(r"C:\Users\a\svchost.exe").0, 2);
    }
}
