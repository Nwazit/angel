//! Attack-style tests against a real engine process in console mode (own temp folder + own pipe names,
//! nothing on the PC is touched). Each test plays the attacker: kill ANGEL, forge its files, guess the
//! password, flood it, spy on its alerts, block its channel.

use angel_core::alert::{Alert, Category, Severity};
use angel_core::pipe;
use angel_core::proto::{Event, Request, Response};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const PW: &str = "owner password 123";

struct Eng {
    child: Child,
    data: PathBuf,
    prefix: String,
    rk: String,
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("angel-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn start(data: &PathBuf, prefix: &str, setup: bool, extra: &[&str]) -> (Child, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_angel-engine"));
    c.args(["console", "--data", data.to_str().unwrap(), "--pipes", prefix, "--fast-gate", "--test-hooks"]);
    if setup {
        c.args(["--setup-password", PW]);
    }
    c.args(extra);
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut rk = String::new();
    let t0 = Instant::now();
    loop {
        let mut l = String::new();
        if out.read_line(&mut l).unwrap() == 0 {
            let mut e = String::new();
            let _ = std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut e);
            panic!("engine exited early: {e}");
        }
        if let Some(k) = l.trim().strip_prefix("RECOVERY_KEY=") {
            rk = k.to_string();
        }
        if l.trim() == "READY" {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "engine did not start");
    }
    std::thread::spawn(move || {
        let mut s = String::new();
        while out.read_line(&mut s).map(|n| n > 0).unwrap_or(false) {
            s.clear();
        }
    });
    (child, rk)
}

impl Eng {
    fn new(name: &str) -> Eng {
        let data = tmp(name);
        let prefix = format!("angel-it-{name}-{}", std::process::id());
        let (child, rk) = start(&data, &prefix, true, &[]);
        Eng { child, data, prefix, rk }
    }
    fn restart(&mut self, extra: &[&str]) {
        let (c, _) = start(&self.data, &self.prefix, false, extra);
        self.child = c;
    }
    fn ctl(&self) -> String {
        format!("{}-control", self.prefix)
    }
    fn req(&self, r: Request) -> Response {
        pipe::request(&self.ctl(), &r).unwrap()
    }
    fn login(&self) -> String {
        match self.req(Request::Auth { password: PW.into() }) {
            Response::AuthOk { token, .. } => token,
            r => panic!("login failed: {r:?}"),
        }
    }
    /// Read the alert stream like the UI does.
    fn events(&self) -> mpsc::Receiver<Event> {
        let (tx, rx) = mpsc::channel();
        let name = format!("{}-events", self.prefix);
        std::thread::spawn(move || {
            let f = match pipe::connect(&name, 3000) {
                Ok(f) => f,
                Err(_) => return,
            };
            let mut rd = BufReader::new(f);
            while let Ok(l) = pipe::read_line(&mut rd, 1 << 20) {
                match serde_json::from_slice::<Event>(&l) {
                    Ok(e) => {
                        if tx.send(e).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        rx
    }
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::thread::sleep(Duration::from_millis(300));
    }
    fn owner_stop(&mut self) {
        let t = self.login();
        assert_eq!(self.req(Request::Shutdown { token: t, uninstall: false, recovery_key: self.rk.clone() }), Response::Ok);
        let _ = self.child.wait();
        std::thread::sleep(Duration::from_millis(300));
    }
}

impl Drop for Eng {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Wait for an alert matching `f` on the stream (skips Hello / Ping / other alerts).
fn wait_alert(rx: &mpsc::Receiver<Event>, secs: u64, f: impl Fn(&Alert) -> bool) -> Option<Alert> {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        match rx.recv_timeout(end - Instant::now()) {
            Ok(Event::Alert(a)) if f(&a) => return Some(a),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    None
}

fn inject(e: &Eng, t: &str, cat: Category, head: &str) -> Response {
    e.req(Request::Inject { token: t.into(), alert: Alert::new(cat, Severity::High, head).path(r"C:\Users\x\AppData\Roaming\evil.exe") })
}

#[test]
fn status_is_open_but_everything_else_needs_the_owner() {
    let e = Eng::new("status");
    match e.req(Request::Status) {
        Response::Status(s) => {
            assert_eq!(s.modules.len(), angel_core::MODULES.len());
            assert!(s.modules.iter().all(|m| m.on));
            assert!(s.gate_ready);
        }
        r => panic!("{r:?}"),
    }
    assert_eq!(e.req(Request::SetModule { token: "".into(), module: "ports".into(), on: false }), Response::NeedAuth);
    assert_eq!(e.req(Request::SetModule { token: "f".repeat(64), module: "ports".into(), on: false }), Response::NeedAuth);
    assert_eq!(e.req(Request::TestAlert { token: "guess".into() }), Response::NeedAuth);
    assert_eq!(e.req(Request::Shutdown { token: "guess".into(), uninstall: true, recovery_key: "AAAA".into() }), Response::NeedAuth);
    assert_eq!(e.req(Request::Inject { token: "guess".into(), alert: Alert::new(Category::SelfTest, Severity::Medium, "x") }), Response::NeedAuth);
}

#[test]
fn password_guessing_is_reported_and_locked() {
    let e = Eng::new("guess");
    let rx = e.events();
    for i in 1..=3 {
        match e.req(Request::Auth { password: format!("guess{i}") }) {
            Response::AuthDenied { fails, retry_after } => {
                assert_eq!(fails, i);
                assert_eq!(retry_after > 0, i == 3);
            }
            r => panic!("{r:?}"),
        }
    }
    // the owner's REAL secrets are refused while locked
    assert!(matches!(e.req(Request::Auth { password: PW.into() }), Response::Locked { .. }));
    let a = wait_alert(&rx, 5, |a| a.category == Category::AgentTamper && a.headline.contains("Wrong ANGEL control password")).expect("red alert for wrong password");
    assert!(a.process.unwrap_or_default().to_lowercase().contains("console-"), "alert names the program that tried");
}

#[test]
fn the_password_alone_controls_and_stops_angel() {
    let mut e = Eng::new("stopkey");
    let t = e.login(); // password only
    // changing a setting works with just the password
    assert_eq!(e.req(Request::SetModule { token: t.clone(), module: "ports".into(), on: false }), Response::Ok);
    // stopping works with just the password too - there is no recovery key (owner, 2026-12-18)
    assert_eq!(e.req(Request::Shutdown { token: t, uninstall: false, recovery_key: String::new() }), Response::Ok);
    let _ = e.child.wait();
    std::thread::sleep(Duration::from_millis(300));
}

/// "Remove ANGEL" / "stop" typed by a person who has no password to type (stdin is empty).
fn cli(prefix: &str, cmd: &str) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_angel-engine")).args([cmd, "--pipes", prefix]).stdin(Stdio::null()).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn no_password_build_never_asks_for_one() {
    // like the real installer: an internal password exists, but the engine runs with no gate
    let data = tmp("nopw");
    let prefix = format!("angel-it-nopw-{}", std::process::id());
    let (child, rk) = start(&data, &prefix, true, &["--open"]);
    let mut e = Eng { child, data, prefix, rk };
    assert!(matches!(e.req(Request::Status), Response::Status(s) if s.open));
    let (ok, out) = cli(&e.prefix, "stop");
    assert!(ok, "{out}");
    assert!(!out.to_lowercase().contains("password"), "a password was asked: {out}");
    assert!(e.child.wait().unwrap().success());
}

#[test]
fn password_build_still_asks_and_refuses() {
    let mut e = Eng::new("haspw");
    for cmd in ["stop", "uninstall"] {
        let (ok, out) = cli(&e.prefix, cmd);
        assert!(!ok, "{cmd} worked with no password: {out}");
        assert!(out.contains("ANGEL password:"), "{out}");
    }
    // the word the open build uses is worth nothing here
    assert_eq!(e.req(Request::Shutdown { token: "open".into(), uninstall: true, recovery_key: String::new() }), Response::NeedAuth);
    assert!(e.child.try_wait().unwrap().is_none(), "ANGEL must still be running");
}

#[test]
fn recovery_key_resets_a_forgotten_password() {
    let e = Eng::new("resetpw");
    // wrong key cannot reset
    assert!(matches!(e.req(Request::ResetPassword { recovery_key: "WRONG-KEY-0000".into(), new_password: "a new long password".into() }), Response::AuthDenied { .. }));
    // right key sets a new password and logs in at once
    let t = match e.req(Request::ResetPassword { recovery_key: e.rk.clone(), new_password: "a new long password".into() }) {
        Response::AuthOk { token, .. } => token,
        r => panic!("{r:?}"),
    };
    assert_eq!(e.req(Request::SetModule { token: t, module: "ports".into(), on: false }), Response::Ok);
    // the new password now opens control; the old one does not
    assert!(matches!(e.req(Request::Auth { password: "a new long password".into() }), Response::AuthOk { .. }));
    assert!(matches!(e.req(Request::Auth { password: PW.into() }), Response::AuthDenied { .. }));
}

#[test]
fn switches_turn_modules_off_and_on() {
    let e = Eng::new("switch");
    let rx = e.events();
    let t = e.login();
    assert_eq!(e.req(Request::SetModule { token: t.clone(), module: "ports".into(), on: false }), Response::Ok);
    assert!(matches!(e.req(Request::SetModule { token: t.clone(), module: "nonsense".into(), on: false }), Response::Error(_)));
    assert_eq!(inject(&e, &t, Category::BackdoorPort, "port 4444 opened (module OFF)"), Response::Ok);
    assert_eq!(inject(&e, &t, Category::ClipboardHijack, "wallet swapped (module ON)"), Response::Ok);
    // (real detectors run too and may report real things on this PC: only look at the injected ones)
    let got = wait_alert(&rx, 5, |a| a.category != Category::SelfTest && a.headline.contains("(module")).unwrap();
    assert_eq!(got.category, Category::ClipboardHijack, "OFF module's alert must not show");
    assert_eq!(e.req(Request::SetModule { token: t.clone(), module: "ports".into(), on: true }), Response::Ok);
    assert_eq!(inject(&e, &t, Category::BackdoorPort, "port 4444 opened (module ON)"), Response::Ok);
    let got = wait_alert(&rx, 5, |a| a.category == Category::BackdoorPort && a.headline.contains("(module")).unwrap();
    assert!(got.headline.contains("ON") && got.path.unwrap().ends_with("evil.exe") && got.seq > 0 && !got.time.is_empty());
    match e.req(Request::Status) {
        Response::Status(s) => assert!(s.modules.iter().all(|m| m.on)),
        r => panic!("{r:?}"),
    }
}

#[test]
fn switches_survive_restart_and_forged_switch_file_is_caught() {
    let mut e = Eng::new("persist");
    let t = e.login();
    assert_eq!(e.req(Request::SetModule { token: t, module: "tokens".into(), on: false }), Response::Ok);
    e.owner_stop();
    e.restart(&[]);
    match e.req(Request::Status) {
        Response::Status(s) => assert!(!s.modules.iter().find(|m| m.key == "tokens").unwrap().on, "owner's OFF kept"),
        r => panic!("{r:?}"),
    }
    e.owner_stop();
    // attacker edits the file to switch the clipboard watcher off
    let p = e.data.join("config.json");
    let s = std::fs::read_to_string(&p).unwrap().replace("\"clipboard\": true", "\"clipboard\": false");
    std::fs::write(&p, s).unwrap();
    e.restart(&[]);
    let rx = e.events();
    assert!(wait_alert(&rx, 5, |a| a.headline.contains("module switches file")).is_some());
    match e.req(Request::Status) {
        Response::Status(s) => assert!(s.modules.iter().all(|m| m.on), "forged file -> everything back ON"),
        r => panic!("{r:?}"),
    }
}

#[test]
fn killing_angel_is_reported_but_owner_stop_is_not() {
    let mut e = Eng::new("kill");
    e.kill(); // attacker: taskkill /f
    e.restart(&[]);
    let rx = e.events();
    assert!(wait_alert(&rx, 5, |a| a.headline.contains("stopped without your password")).is_some());
    drop(rx);
    e.owner_stop();
    e.restart(&[]);
    let rx = e.events();
    let t = e.login();
    assert_eq!(e.req(Request::TestAlert { token: t }), Response::Ok);
    let first = wait_alert(&rx, 5, |a| !matches!(a.category, Category::RemoteDesktop | Category::BackdoorPort | Category::Persistence | Category::HiddenAccount | Category::SilentScript | Category::UpdateAvailable)).unwrap();
    assert_eq!(first.category, Category::SelfTest, "owner stop must not raise the kill alert");
    // a plain-text fake "owner stop" file does not fool it
    e.kill();
    std::fs::write(e.data.join("owner_stop.flag"), "owner-stop").unwrap();
    e.restart(&[]);
    let rx = e.events();
    assert!(wait_alert(&rx, 5, |a| a.headline.contains("stopped without your password")).is_some());
}

#[test]
fn edited_log_is_caught_and_kept_as_evidence() {
    let mut e = Eng::new("log");
    let t = e.login();
    for i in 0..3 {
        inject(&e, &t, Category::Persistence, &format!("run key {i}"));
    }
    e.owner_stop();
    // attacker removes the line that shows his run key
    let p = e.data.join("alerts.log");
    let lines: Vec<String> = std::fs::read_to_string(&p).unwrap().lines().filter(|l| !l.contains("run key 1")).map(String::from).collect();
    std::fs::write(&p, lines.join("\n") + "\n").unwrap();
    e.restart(&[]);
    let rx = e.events();
    let a = wait_alert(&rx, 5, |a| a.headline.contains("alert log was tampered")).expect("log tamper alert");
    assert!(std::path::Path::new(&a.path.unwrap()).exists(), "evidence kept");
    let t = e.login();
    match e.req(Request::VerifyLog { token: t }) {
        Response::LogReport { problems, .. } => assert!(problems.is_empty(), "new chain is clean"),
        r => panic!("{r:?}"),
    }
}

#[test]
fn junk_huge_and_silent_clients_cannot_jam_control() {
    let e = Eng::new("jam");
    // garbage
    let mut f = pipe::connect(&e.ctl(), 2000).unwrap();
    f.write_all(b"\x00\x01 not json\n").unwrap();
    let mut rd = BufReader::new(f);
    let l = pipe::read_line(&mut rd, 1 << 16).unwrap();
    assert!(String::from_utf8_lossy(&l).contains("bad request"));
    // 200 KB request
    let mut f = pipe::connect(&e.ctl(), 2000).unwrap();
    let _ = f.write_all(&vec![b'a'; 200_000]);
    let mut rd = BufReader::new(f);
    if let Ok(l) = pipe::read_line(&mut rd, 1 << 16) {
        assert!(String::from_utf8_lossy(&l).contains("too large"));
    }
    // 4 clients connect and say nothing: every pipe slot is taken, so the 5 s cut-off must free one
    let silent: Vec<_> = (0..4).map(|_| pipe::connect(&e.ctl(), 2000).unwrap()).collect();
    let t0 = Instant::now();
    assert!(matches!(e.req(Request::Status), Response::Status(_)), "control still answers");
    assert!(t0.elapsed() < Duration::from_secs(8));
    drop(silent);
}

#[test]
fn stranger_cannot_read_the_alert_stream() {
    let data = tmp("spy");
    let prefix = format!("angel-it-spy-{}", std::process::id());
    // only notepad would be allowed: this test program is a stranger
    let (child, rk) = start(&data, &prefix, true, &["--ui-path", r"C:\Windows\System32\notepad.exe"]);
    let e = Eng { child, data, prefix, rk };
    let rx = e.events();
    assert!(rx.recv_timeout(Duration::from_secs(3)).is_err(), "stranger gets nothing, not even Hello");
    let t = e.login();
    std::thread::sleep(Duration::from_millis(300));
    match e.req(Request::VerifyLog { token: t }) {
        Response::LogReport { records, problems } => {
            assert!(problems.is_empty());
            assert!(records >= 1, "the spy attempt was logged");
        }
        r => panic!("{r:?}"),
    }
}

#[test]
fn alert_flood_is_held_back() {
    let e = Eng::new("flood");
    let t = e.login();
    for i in 0..80 {
        inject(&e, &t, Category::SilentScript, &format!("spam {i}"));
    }
    match e.req(Request::Status) {
        // 80 sent; at most 30 + the "held back" note pass. The real detectors may add a few
        // findings of the test PC itself (e.g. unsigned autostarts), so allow a margin.
        Response::Status(s) => assert!(s.alerts_total <= 45, "flood capped, got {}", s.alerts_total),
        r => panic!("{r:?}"),
    }
}

#[test]
fn alerts_wait_for_the_ui() {
    let e = Eng::new("queue");
    let t = e.login();
    inject(&e, &t, Category::TokenTheft, "Discord token read by stealer.exe");
    std::thread::sleep(Duration::from_millis(500));
    let rx = e.events(); // UI connects later
    let a = wait_alert(&rx, 5, |a| a.category == Category::TokenTheft).expect("queued alert delivered");
    assert!(a.headline.contains("Discord"));
}

#[test]
fn wiped_data_folder_is_caught_when_installed() {
    let mut e = Eng::new("wipe");
    let marker = e.data.with_extension("marker");
    std::fs::write(&marker, "installed").unwrap();
    e.owner_stop();
    for f in ["secret.key", "alerts.log", "alerts.head", "auth.json", "config.json"] {
        let _ = std::fs::remove_file(e.data.join(f));
    }
    e.restart(&["--marker", marker.to_str().unwrap()]);
    let rx = e.events();
    assert!(wait_alert(&rx, 5, |a| a.headline.contains("secret key was deleted")).is_some());
}

#[test]
fn second_engine_or_squatter_cannot_take_the_channel() {
    let e = Eng::new("twin");
    // a second engine on the same pipe names must not steal the UI's alert channel
    let data2 = tmp("twin2");
    let mut c = Command::new(env!("CARGO_BIN_EXE_angel-engine"))
        .args(["console", "--data", data2.to_str().unwrap(), "--pipes", &e.prefix, "--fast-gate"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let _ = c.kill();
    let _ = c.wait();
    let rx = e.events();
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Event::Hello { .. }) => {}
        r => panic!("original engine must still own the channel: {r:?}"),
    }
}

fn clip_alert(head: &str) -> Alert {
    Alert::new(Category::ClipboardHijack, Severity::Critical, head)
}

#[test]
fn fake_report_from_a_stranger_is_refused_and_reported() {
    let data = tmp("fakereport");
    let prefix = format!("angel-it-fakereport-{}", std::process::id());
    // only notepad would be "the ANGEL tray": this test program is a stranger
    let (child, rk) = start(&data, &prefix, true, &["--ui-path", r"C:\Windows\System32\notepad.exe"]);
    let e = Eng { child, data, prefix, rk };
    assert!(matches!(e.req(Request::Report { alert: clip_alert("FAKE wallet swap from a stranger") }), Response::Error(_)));
    std::thread::sleep(Duration::from_millis(500));
    let log = std::fs::read_to_string(e.data.join("alerts.log")).unwrap();
    assert!(log.contains("tried to send ANGEL a fake alert"), "stranger reported");
    assert!(!log.contains("FAKE wallet swap"), "its fake alert was not stored");
}

#[test]
fn clipboard_reports_obey_the_switch_and_only_clipboard_is_accepted() {
    let e = Eng::new("clipreport");
    let rx = e.events();
    assert_eq!(e.req(Request::Report { alert: clip_alert("wallet swapped (clip ON)") }), Response::Ok);
    let got = wait_alert(&rx, 5, |a| a.headline.contains("(clip")).expect("delivered");
    assert!(got.headline.contains("ON") && got.seq > 0, "stored in the signed log");
    // other categories cannot be pushed through this door
    let mut fake = clip_alert("fake port");
    fake.category = Category::BackdoorPort;
    assert!(matches!(e.req(Request::Report { alert: fake }), Response::Error(_)));
    // switch OFF -> dropped
    let t = e.login();
    assert_eq!(e.req(Request::SetModule { token: t.clone(), module: "clipboard".into(), on: false }), Response::Ok);
    assert_eq!(e.req(Request::Report { alert: clip_alert("wallet swapped (clip OFF)") }), Response::Ok);
    assert_eq!(e.req(Request::TestAlert { token: t }), Response::Ok);
    let next = wait_alert(&rx, 5, |a| a.headline.contains("(clip") || a.category == Category::SelfTest).unwrap();
    assert_eq!(next.category, Category::SelfTest, "OFF clipboard alert must not show");
}

#[test]
fn an_alert_keeps_its_whole_evidence() {
    let e = Eng::new("evidence");
    let t = e.login();
    let rx = e.events();
    let pid = std::process::id();
    let a = Alert::new(Category::TokenTheft, Severity::High, "evidence test").pid(pid);
    assert_eq!(e.req(Request::Inject { token: t.clone(), alert: a }), Response::Ok);
    // the pop-up gets everything at once
    let got = wait_alert(&rx, 5, |a| a.headline == "evidence test").expect("alert");
    assert!(got.part("Event tree (who started who)").unwrap().contains("<-- THIS ALERT"));
    assert!(got.report(&[]).contains("COMMAND EXECUTED"));
    // lists stay light, the opened alert is whole and is the signed one
    let Response::Alerts(l) = e.req(Request::History { token: t.clone(), limit: 50 }) else { panic!() };
    assert!(l.iter().all(|a| a.evidence.is_empty()));
    let r = e.req(Request::AlertDetail { token: t.clone(), seq: got.seq });
    assert_eq!(r, Response::Alerts(vec![got]));
    assert_eq!(e.req(Request::AlertDetail { token: t.clone(), seq: 999_999 }), Response::Alerts(vec![]));
    // private: only with the owner's session; and the signed log is still intact
    assert_eq!(e.req(Request::AlertDetail { token: "x".into(), seq: 1 }), Response::NeedAuth);
    assert!(matches!(e.req(Request::VerifyLog { token: t }), Response::LogReport { problems, .. } if problems.is_empty()));
}
