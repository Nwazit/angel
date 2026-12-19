//! Messages between the engine and the UI. One JSON object per line, at most MAX_LINE bytes.

use crate::alert::Alert;
use serde::{Deserialize, Serialize};

pub const MAX_LINE: usize = 64 * 1024;

/// Control pipe: UI -> engine (one request per connection).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Request {
    Status,
    /// Everyday unlock: the password alone opens control.
    Auth { password: String },
    /// Owner forgot the password: the recovery key sets a new one and logs in.
    ResetPassword { recovery_key: String, new_password: String },
    SetModule { token: String, module: String, on: bool },
    /// How often a check runs: 0 fast, 1 normal, 2 light.
    SetFreq { token: String, module: String, level: u8 },
    /// How hard ANGEL may work: 0 light, 1 balanced, 2 full.
    SetLoad { token: String, level: u8 },
    TestAlert { token: String },
    VerifyLog { token: String },
    Logout { token: String },
    /// The latest alerts from the signed log (newest first).
    History { token: String, limit: u32 },
    /// Start a scan now. deep = every file on the fixed drives, signatures checked (heavy).
    Scan { token: String, deep: bool },
    ScanStop { token: String },
    /// What the current / last scan found.
    ScanResults { token: String },
    /// A live deep view of one watcher's whole domain (ports, remote desktop, tokens, wallets, dns…).
    /// Read-only: it gathers and returns a table, it never blocks or changes anything.
    Inspect { token: String, topic: String },
    /// Start downloading + verifying the available update, reporting progress in Status.update.
    /// Notify-only still: it fetches and checks the package, it never silently swaps the running app.
    StartInstall { token: String },
    /// Check the version feed right now (the "Check for update" button).
    CheckUpdate { token: String },
    /// Owner stop (the only way to stop ANGEL without it being reported as an attack).
    /// `uninstall` = also remove the service, the watchdog and the locks.
    /// Needs the recovery key as well as a password session: a stolen password alone cannot kill ANGEL.
    Shutdown { token: String, uninstall: bool, recovery_key: String },
    /// From the ANGEL tray only (the engine checks the sender's program): an alert found in the user's
    /// session, where the engine cannot look (the clipboard). Only ClipboardHijack is accepted.
    Report { alert: Alert },
    /// Test builds only (engine started with --test-hooks): push an alert as if a module found it.
    Inject { token: String, alert: Alert },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ModuleState {
    pub key: String,
    pub label: String,
    pub about: String,
    pub on: bool,
    /// false = switch exists, detector not built yet
    pub built: bool,
    /// frequency level (0 fast, 1 normal, 2 light)
    #[serde(default)]
    pub freq: u8,
    /// how often it looks now, in ms (None = live: it is told by Windows the moment something happens)
    #[serde(default)]
    pub every_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Status {
    pub version: String,
    pub uptime_secs: u64,
    pub alerts_total: u64,
    pub ui_connected: bool,
    pub modules: Vec<ModuleState>,
    pub gate_ready: bool,
    /// TEST/no-password mode: the engine has no owner gate, so the UI must not ask for a password.
    #[serde(default)]
    pub open: bool,
    /// scan load (0 light, 1 balanced, 2 full)
    #[serde(default)]
    pub load: u8,
    /// the engine's memory, MB
    #[serde(default)]
    pub mem_mb: f32,
    /// the engine's CPU time so far, seconds (the panel turns it into %)
    #[serde(default)]
    pub cpu_secs: f64,
    /// the current or last scan
    #[serde(default)]
    pub scan: Option<ScanState>,
    /// A newer version + the in-app install progress. None = up to date / not checked yet.
    #[serde(default)]
    pub update: Option<UpdateInfo>,
    /// True while a manual "Check for update" is running.
    #[serde(default)]
    pub checking: bool,
    /// Seconds since the last update check finished (None = never checked this run).
    #[serde(default)]
    pub checked_secs: Option<u64>,
}

/// Where the in-app update is in its life: shown as a card on the Home screen.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub enum UpdatePhase {
    /// A newer version exists; the owner has not pressed Install yet.
    #[default]
    Available,
    /// Downloading the package.
    Downloading,
    /// Checking the package's SHA-256.
    Verifying,
    /// Downloaded + verified; restart ANGEL to finish applying it.
    Ready,
    /// Something went wrong (offline, bad checksum): see `error`.
    Failed,
}

/// A newer ANGEL and the state of installing it, carried in Status so the panel can draw the card.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub notes: String,
    /// Human release page (the "what's new" link).
    pub url: String,
    /// Direct download for the package. Empty = notify-only (no in-app Install button).
    #[serde(default)]
    pub download: String,
    /// Expected SHA-256 of the package (empty = skip the check).
    #[serde(default)]
    pub sha256: String,
    /// Package size in bytes, if the feed gave one (for the progress bar).
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub phase: UpdatePhase,
    /// 0..=100 while downloading.
    #[serde(default)]
    pub pct: u8,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct ScanState {
    pub running: bool,
    pub deep: bool,
    /// what it is looking at now ("Autostart places", "Running programs", "Files")
    pub phase: String,
    /// files / entries looked at so far
    pub checked: u64,
    pub found: u64,
    /// the file or place being looked at now
    pub now: String,
    pub took_ms: u64,
    /// local time it started
    pub started: String,
    pub stopped_by_owner: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Response {
    Status(Status),
    AuthOk { token: String, expires_in: u64 },
    AuthDenied { fails: u32, retry_after: u64 },
    Locked { retry_after: u64 },
    NeedAuth,
    Ok,
    LogReport { records: u64, problems: Vec<String> },
    Alerts(Vec<Alert>),
    Inspection(Inspection),
    Error(String),
}

/// One row of a watcher's deep view. `flag`: 0 = normal, 1 = worth a look, 2 = suspicious.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InspectRow {
    pub cells: Vec<String>,
    pub flag: u8,
}

/// A watcher's whole domain as a titled table (ports open, remote-desktop state, token stores …).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Inspection {
    pub topic: String,
    pub title: String,
    pub summary: String,
    pub columns: Vec<String>,
    pub rows: Vec<InspectRow>,
}

/// Event pipe: engine -> UI (stream).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Event {
    Hello { version: String },
    Alert(Alert),
    Ping,
}
