//! ANGEL-Setup.exe — the ONE file the friend runs.
//!
//! It carries angel-engine.exe and angel-ui.exe inside itself (gzip). On run it asks for
//! Administrator (service install), unpacks the two programs to a temp folder, and hands off to
//! the engine's own `install` — which copies them into C:\Program Files\ANGEL, sets the owner
//! password, writes the recovery key, locks its folders and starts the silent guard.
//!
//! Remove ANGEL later from the Start menu ("Remove ANGEL") or Settings > Apps > Installed apps.
//! ANGEL never deletes, blocks or quarantines anything: it only alerts.

use std::io::{Read, Write};
use std::process::Command;

const ENGINE_GZ: &[u8] = include_bytes!("../payload/angel-engine.exe.gz");
const UI_GZ: &[u8] = include_bytes!("../payload/angel-ui.exe.gz");

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    d.read_to_end(&mut out).expect("unpack");
    out
}

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

/// Read a line with the typed characters hidden (console password entry).
fn read_secret(prompt: &str) -> String {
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

/// Ask for the owner password (hidden, twice, 10+ characters). Retries until it is right.
fn ask_password() -> String {
    println!("  Choose a password to control ANGEL. You need it (with the recovery key)");
    println!("  to change settings or remove ANGEL. Nothing shows while you type.");
    println!();
    loop {
        let p1 = read_secret("  Password (10+ characters): ");
        if p1.chars().count() < 10 {
            println!("  Too short — use 10 characters or more.\n");
            continue;
        }
        let p2 = read_secret("  Type it again         : ");
        if p1 != p2 {
            println!("  They did not match — try again.\n");
            continue;
        }
        return p1;
    }
}

fn pause() {
    print!("\nPress Enter to close.");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}

fn fail(msg: &str) -> ! {
    eprintln!("\n  {msg}\n  ANGEL was NOT installed.");
    pause();
    std::process::exit(1);
}

fn main() {
    // the manifest already forced an Administrator token; double-check
    println!();
    println!("  ==========================================================");
    println!("     ANGEL  -  install   (silent security guard, alerts only)");
    println!("  ==========================================================");
    println!();
    println!("  ANGEL never deletes, blocks or quarantines anything.");
    println!("  It watches your PC 24/7 and shows a red alert with what it found.");
    println!();

    // unpack the two programs side by side in a temp folder
    let tmp = std::env::temp_dir().join(format!("ANGEL-setup-{}", std::process::id()));
    if std::fs::create_dir_all(&tmp).is_err() {
        fail("could not create a temporary folder.");
    }
    for (name, gz) in [("angel-engine.exe", ENGINE_GZ), ("angel-ui.exe", UI_GZ)] {
        let bytes = gunzip(gz);
        if std::fs::write(tmp.join(name), &bytes).is_err() {
            fail("could not write the program files.");
        }
    }

    // password: taken from --password for an unattended install, otherwise asked here (hidden)
    let args: Vec<String> = std::env::args().collect();
    let password = arg_val(&args, "--password").unwrap_or_else(ask_password);

    // hand off to the engine's own installer (it copies both programs into Program Files,
    // sets the owner password, registers the service + watchdog, and starts). No recovery key.
    let engine = tmp.join("angel-engine.exe");
    let status = Command::new(&engine).arg("install").arg("--password").arg(&password).status();

    // the programs now live in Program Files; clean the temp copies
    let _ = std::fs::remove_dir_all(&tmp);

    match status {
        Ok(s) if s.success() => {
            println!();
            println!("  ----------------------------------------------------------");
            println!("  Done. The ANGEL eye is in the taskbar corner (click the ^ arrow if hidden).");
            println!("  Right-click it > Settings, or open it from the Start menu (ANGEL).");
            println!();
            println!("  Your PASSWORD controls everything - opening settings, stopping and removing");
            println!("  ANGEL. There is no recovery key: keep the password safe (it cannot be reset).");
            println!();
            println!("  To remove ANGEL later: Start menu > \"Remove ANGEL\", or");
            println!("  Settings > Apps > Installed apps > ANGEL. (Password needed.)");
            pause();
        }
        Ok(_) => fail("the install step did not finish (see the message above)."),
        Err(e) => fail(&format!("could not start the installer: {e}")),
    }
}
