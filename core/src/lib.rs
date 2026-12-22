//! ANGEL core: shared by the engine (service) and the UI.
//! Alert model, hash-chained alert log, module switches (config), owner gate, wire protocol, named pipes.
//! ANGEL never deletes, quarantines or kills anything: it only reports.

pub mod alert;
pub mod chain;
pub mod config;
pub mod detect;
pub mod gate;
pub mod pipe;
pub mod proto;
pub mod report;
pub mod win;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE_NAME: &str = "ANGEL";

/// Every detection module, with its switch key, label and one-line description.
pub const MODULES: &[(&str, &str, &str)] = &[
    ("ports", "Backdoor ports", "New listening ports and the program behind them"),
    ("remote_desktop", "Remote desktop", "RDP, AnyDesk, TeamViewer and friends you did not start"),
    ("clipboard", "Clipboard hijack", "Wallet addresses swapped behind your back"),
    ("persistence", "Persistence", "Autostarts, services, hidden scheduled tasks, WMI"),
    ("accounts", "Accounts + RDP", "Hidden or new users, new admins, RDP switched on"),
    ("silent_exec", "Silent scripts", "Hidden-window scripts and programs running unseen"),
    ("extensions", "Browser extensions", "New or changed browser extensions"),
    ("wallet_files", "Wallet files", "Wallet files read by a stranger program"),
    ("tokens", "Token theft", "Discord, Telegram, browser session stores read by a stranger"),
    ("browser_debug", "Browser debug port", "A program reading your logins through the browser's open DevTools port"),
    ("dns_proxy", "DNS / proxy", "Hosts file, DNS, proxy and root-certificate changes"),
    ("network", "Network watch", "Programs phoning out: C2 beacons, backdoor ports, port scans"),
    ("updates", "Updates", "Checks GitHub for a newer ANGEL and tells you (no auto-install)"),
];

pub fn module_known(key: &str) -> bool {
    MODULES.iter().any(|m| m.0 == key)
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Write a file atomically (temp file + rename) so a crash never leaves half a file.
/// Write every crash (panic) with where it happened to `path`, then let the normal handling go on
/// (a crashing detector thread is caught and restarted; a crashed process is restarted by its supervisor).
pub fn crash_log(path: std::path::PathBuf) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        let thread = std::thread::current().name().unwrap_or("main").to_string();
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        // keep the file small: start over past 256 KB
        if std::fs::metadata(&path).map(|m| m.len() > 256 * 1024).unwrap_or(false) {
            let _ = std::fs::remove_file(&path);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{} v{} [{}] {}", now_secs(), VERSION, thread, info);
        }
        prev(info);
    }));
}

pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}
