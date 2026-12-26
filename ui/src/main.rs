#![windows_subsystem = "windows"] // no console window, ever
//! angel-ui  tray  | popup | panel      [--pipes PREFIX] [--spool DIR]
//! tray  : tiny always-running part in your session: tray icon, receives alerts from the engine, opens the pop-up
//! popup : the red alert window (only lives while it shows something)
//! panel : the owner control panel (asks a password only when the engine says it has one)

mod appicon;
mod clipwatch;
mod crt;
mod panel;
mod popup;
mod prefs;
mod spool;
mod theme;
mod tray;

use std::path::PathBuf;

#[derive(Clone)]
pub struct Args {
    pub mode: String,
    pub pipes: String,
    pub spool: PathBuf,
    /// Test only: if given, the panel unlocks itself with this password on open (so a live test
    /// build can be shown without typing). The real installer never passes it.
    pub auto_pw: Option<String>,
    /// Test only: no owner gate at all - the panel opens straight into the app, no password, no
    /// session expiry (pair with the engine's `console --open`). The real installer never passes it.
    pub open: bool,
}

fn parse() -> Args {
    let a: Vec<String> = std::env::args().collect();
    let val = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned());
    Args {
        mode: a.get(1).cloned().unwrap_or_else(|| "tray".into()),
        pipes: val("--pipes").unwrap_or_else(|| "angel".into()),
        spool: val("--spool").map(PathBuf::from).unwrap_or_else(spool::default_dir),
        auto_pw: val("--password"),
        open: a.iter().any(|x| x == "--open"),
    }
}

/// One instance per mode + pipe prefix. Returns None if another one already runs.
pub fn single_instance(tag: &str) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = format!("Local\\ANGEL-{tag}").encode_utf16().chain(Some(0)).collect();
    let h = unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) }.ok()?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return None;
    }
    Some(h)
}

pub fn spawn_self(mode: &str, args: &Args) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).args([mode, "--pipes", &args.pipes, "--spool", &args.spool.to_string_lossy()]).args(args.open.then_some("--open")).spawn();
    }
}

fn main() {
    let args = parse();
    angel_core::crash_log(spool::default_dir().with_file_name("crash.log"));
    let r = match args.mode.as_str() {
        "popup" => popup::run(args),
        "panel" => panel::run(args),
        _ => tray::run(args),
    };
    if let Err(e) = r {
        let _ = std::fs::write(spool::default_dir().with_file_name("ui-error.txt"), e);
    }
}
