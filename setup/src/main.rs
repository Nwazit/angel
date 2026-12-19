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
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

const ENGINE_GZ: &[u8] = include_bytes!("../payload/angel-engine.exe.gz");
const UI_GZ: &[u8] = include_bytes!("../payload/angel-ui.exe.gz");
const NO_WINDOW: u32 = 0x0800_0000;

/// Set by `--silent` / `/S`: no prompts, no pause, no console output — for an unattended / agent install.
static SILENT: AtomicBool = AtomicBool::new(false);
fn silent() -> bool {
    SILENT.load(Ordering::Relaxed)
}

/// A random password for an unattended install (while ANGEL runs open / no-gate, it is never typed;
/// the agent can also pass its own with --password). xorshift from the clock + pid — fine for this.
fn gen_password() -> String {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1)
        ^ (std::process::id() as u64).rotate_left(21);
    let mut x = seed | 1;
    let mut s = String::new();
    for _ in 0..24 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(char::from(b'a' + (x % 26) as u8));
    }
    s
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    d.read_to_end(&mut out).expect("unpack");
    out
}

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn pause() {
    if silent() {
        return;
    }
    print!("\nPress Enter to close.");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}

fn fail(msg: &str) -> ! {
    if silent() {
        // leave a trace for the agent to read, since there is no console to show it on
        let _ = std::fs::write(std::env::temp_dir().join("angel-setup-error.txt"), msg);
    } else {
        eprintln!("\n  {msg}\n  ANGEL was NOT installed.");
        pause();
    }
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--silent" || a == "/S" || a == "-s") {
        SILENT.store(true, Ordering::Relaxed);
    }
    // the manifest already forced an Administrator token; double-check
    if !silent() {
        println!();
        println!("  ==========================================================");
        println!("     ANGEL  -  install   (silent security guard, alerts only)");
        println!("  ==========================================================");
        println!();
        println!("  ANGEL never deletes, blocks or quarantines anything.");
        println!("  It watches your PC 24/7 and shows a red alert with what it found.");
        println!();
    }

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

    // No password step: this build opens with no gate, so the installer just auto-generates a
    // throwaway password (used only internally; pass --password to set a real one for the gated build).
    let password = arg_val(&args, "--password").unwrap_or_else(gen_password);

    // hand off to the engine's own installer (it copies both programs into Program Files,
    // sets the owner password, registers the service + watchdog, and starts). No recovery key.
    let engine = tmp.join("angel-engine.exe");
    let mut cmd = Command::new(&engine);
    cmd.arg("install").arg("--password").arg(&password);
    if silent() {
        cmd.creation_flags(NO_WINDOW);
    }
    let status = cmd.status();

    // the programs now live in Program Files; clean the temp copies
    let _ = std::fs::remove_dir_all(&tmp);

    match status {
        Ok(s) if s.success() => {
            if !silent() {
                println!();
                println!("  ----------------------------------------------------------");
                println!("  Done. The ANGEL eye is in the taskbar corner (click the ^ arrow if hidden).");
                println!("  Right-click it > Settings, or open it from the Start menu / Desktop (ANGEL).");
                println!();
                println!("  To remove ANGEL later: Start menu > \"Remove ANGEL\", or");
                println!("  Settings > Apps > Installed apps > ANGEL.");
                pause();
            }
            std::process::exit(0);
        }
        Ok(_) => fail("the install step did not finish."),
        Err(e) => fail(&format!("could not start the installer: {e}")),
    }
}
