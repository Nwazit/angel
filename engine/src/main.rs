//! angel-engine
//!   service                       (started by Windows; never by hand)
//!   install [--password PW]       (admin) installs, or repairs an ANGEL that has no password
//!   uninstall                     ANGEL removes itself (the log is kept); asks a password only if ANGEL has one
//!   stop                          owner stop (not reported as an attack); asks a password only if ANGEL has one
//!   watchdog                      (scheduled task) restarts / restores ANGEL
//!   console --data DIR --pipes NAME [--setup-password PW] [--fast-gate] [--ui-path EXE] [--test-hooks] [--marker FILE]
//!                                 run in a terminal (tests / sandbox)

mod detectors;
mod engine;
mod evidence;
mod inspect;
mod modules;
mod scan;
mod service;
mod session;

use angel_core::gate::{Gate, Policy};
use angel_core::proto::{Request, Response};
use std::path::PathBuf;

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn read_secret(prompt: &str) -> String {
    use std::io::Write;
    use windows::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE};
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut old = CONSOLE_MODE(0);
    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) }.ok();
    let hid = h.map(|h| unsafe { GetConsoleMode(h, &mut old).is_ok() && SetConsoleMode(h, old & !ENABLE_ECHO_INPUT).is_ok() }).unwrap_or(false);
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    if hid {
        unsafe {
            let _ = SetConsoleMode(h.unwrap(), old);
        }
        println!();
    }
    s.trim_end_matches(['\r', '\n']).to_string()
}

/// Stop / remove from the terminal. An engine without a gate is asked directly: its internal password
/// was made up by the installer and nobody knows it. Otherwise the owner password authorizes it.
fn owner_request(args: &[String], make: impl Fn(String) -> Request) -> Result<(), String> {
    let ctl = format!("{}-control", arg_val(args, "--pipes").unwrap_or_else(|| "angel".into()));
    if matches!(angel_core::pipe::request(&ctl, &Request::Status)?, Response::Status(s) if s.open) {
        return match angel_core::pipe::request(&ctl, &make("open".into()))? {
            Response::Ok => Ok(()),
            r => Err(format!("{r:?}")),
        };
    }
    let pw = read_secret("ANGEL password: ");
    match angel_core::pipe::request(&ctl, &Request::Auth { password: pw })? {
        Response::AuthOk { token, .. } => match angel_core::pipe::request(&ctl, &make(token))? {
            Response::Ok => Ok(()),
            Response::AuthDenied { .. } => Err("not allowed".into()),
            r => Err(format!("{r:?}")),
        },
        Response::AuthDenied { retry_after, .. } => Err(if retry_after > 0 { format!("wrong password. Locked for {retry_after} s") } else { "wrong password".into() }),
        Response::Locked { retry_after } => Err(format!("locked, try again in {retry_after} s")),
        r => Err(format!("{r:?}")),
    }
}

fn main() {
    angel_core::crash_log(service::data_dir().join("crash.log"));
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let r: Result<(), String> = match cmd {
        "service" => service::dispatch(),
        "watchdog" => service::watchdog(),
        "install" => {
            // the one-file installer (ANGEL-Setup.exe) passes the password it already collected;
            // a plain terminal install still asks here
            let (p1, p2) = match arg_val(&args, "--password") {
                Some(p) => (p.clone(), p),
                // no gate in this build: nothing to choose, the internal password is never typed
                None if service::OPEN => {
                    let p = hex::encode(rand::random::<[u8; 16]>());
                    (p.clone(), p)
                }
                None => (read_secret("Choose ANGEL password (10+ characters): "), read_secret("Type it again: ")),
            };
            if p1 != p2 {
                Err("the two passwords are different".into())
            } else {
                service::install(service::InstallArgs { password: p1 }).map(|()| {
                    if service::OPEN {
                        println!("\nANGEL is installed and running. No password is needed.");
                    } else {
                        println!("\nANGEL is installed and running. Your password controls it - keep it safe (there is no recovery key).");
                    }
                })
            }
        }
        "uninstall" => owner_request(&args, |t| Request::Shutdown { token: t, uninstall: true, recovery_key: String::new() }).map(|_| println!("ANGEL is removing itself. Its log stays in {}", service::data_dir().display())),
        "stop" => owner_request(&args, |t| Request::Shutdown { token: t, uninstall: false, recovery_key: String::new() }).map(|_| println!("ANGEL stopped by its owner.")),
        "console" => console(&args),
        _ => {
            eprintln!("usage: angel-engine install | uninstall | stop | console ... (see source header)");
            Ok(())
        }
    };
    let failed = r.is_err();
    if let Err(e) = r {
        eprintln!("ANGEL: {e}");
    }
    // started from the Start menu / Installed apps: keep the window open so the result can be read
    if args.iter().any(|a| a == "--pause") {
        println!("\nPress Enter to close.");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
    if failed {
        std::process::exit(1);
    }
}

fn console(args: &[String]) -> Result<(), String> {
    let data = PathBuf::from(arg_val(args, "--data").ok_or("--data DIR needed")?);
    let prefix = arg_val(args, "--pipes").unwrap_or_else(|| "angel-console".into());
    let mut policy = Policy::default();
    if args.iter().any(|a| a == "--fast-gate") {
        policy.test_fast_hash = true;
        policy.attempt_delay_ms = 50;
    }
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    if let Some(pw) = arg_val(args, "--setup-password") {
        let kp = data.join("secret.key");
        if !kp.exists() {
            angel_core::write_atomic(&kp, &rand::random::<[u8; 32]>()).map_err(|e| e.to_string())?;
        }
        let key = std::fs::read(&kp).map_err(|e| e.to_string())?;
        let (_, rk) = Gate::setup(&data.join("auth.json"), &key, &pw, policy.clone()).map_err(|e| format!("{e:?}"))?;
        println!("RECOVERY_KEY={rk}");
    }
    let opts = engine::Opts {
        data,
        pipe_prefix: prefix,
        secure_pipes: true,
        policy,
        ui_path: arg_val(args, "--ui-path").map(PathBuf::from),
        test_hooks: args.iter().any(|a| a == "--test-hooks"),
        install_marker: arg_val(args, "--marker").map(PathBuf::from),
        open: args.iter().any(|a| a == "--open"),
    };
    let sh = engine::Shared::new(opts).map_err(|e| e.to_string())?;
    sh.take_pending();
    let r = engine::run(sh.clone(), || {
        use std::io::Write;
        println!("READY");
        let _ = std::io::stdout().flush();
    });
    let by_owner = sh.owner_stop.load(std::sync::atomic::Ordering::SeqCst);
    sh.mark_clean_exit(by_owner);
    println!("STOPPED owner={by_owner}");
    r
}
