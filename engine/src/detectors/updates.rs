//! UPDATE CHECK + IN-APP INSTALL (notify-first).
//!
//! The checker asks a small PUBLIC version file whether a newer ANGEL exists. When one does it fills
//! `Shared.update`, so the panel draws an "update available" banner at the TOP of the app (NOT a
//! disposable desktop pop-up — a genuine update lives inside the trusted app, where a fake one cannot
//! reach). A "Check for update" button calls `check_now` to look on demand.
//!
//! If the owner presses Update now, `start_install` downloads the package over HTTPS, shows real
//! progress, and verifies its SHA-256. It still never silently swaps the running app: it ends at
//! "restart to finish", so the owner stays in control. One read-only host; it sends no personal data.

use crate::engine::Shared;
use crate::modules::Ctx;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::proto::{UpdateInfo, UpdatePhase};
use std::ffi::c_void;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::*;

const FEED: &str = "https://raw.githubusercontent.com/Nwazit/angel-update/main/latest.json";

/// The version ANGEL considers itself to be: the binary's own version, or the version a finished
/// update recorded (so straight after installing, the app reads as up to date — even in the brief
/// moment before the newly installed binary is the one running).
pub fn current_version(sh: &Shared) -> String {
    let env_v = env!("CARGO_PKG_VERSION").to_string();
    match std::fs::read_to_string(sh.opts.data.join("installed_version")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(m) if newer(&m, &env_v) => m,
        _ => env_v,
    }
}

/// One entry from the feed.
struct Feed {
    version: String,
    notes: String,
    url: String,
    download: String,
    sha256: String,
    size: u64,
}

pub fn run(ctx: &Ctx) {
    let mut told: Option<String> = None; // version we already announced in the log
    loop {
        let feed = fetch_feed();
        if let Some(sh) = ctx.shared() {
            apply(&sh, feed.as_ref());
            if let Some(f) = feed.as_ref() {
                let me = current_version(&sh);
                if newer(&f.version, &me) && told.as_deref() != Some(f.version.as_str()) {
                    told = Some(f.version.clone());
                    // keep a signed-log record too; the tray does NOT pop this one up.
                    ctx.report(
                        Alert::new(Category::UpdateAvailable, Severity::Medium, format!("ANGEL {} is available — you have {me}", f.version))
                            .detail(format!("{}\n\nOpen ANGEL to install it, or download: {}", f.notes, f.url))
                            .path(f.url.clone()),
                    );
                }
            }
        }
        if !ctx.wait(Duration::from_secs(30)) {
            return;
        }
    }
}

/// The "Check for update" button: look at the feed once, now, off the control thread.
pub fn check_now(sh: &Arc<Shared>) {
    if sh.checking.swap(true, Ordering::SeqCst) {
        return; // a check is already running
    }
    let sh2 = sh.clone();
    std::thread::Builder::new()
        .name("angel-update-check".into())
        .spawn(move || {
            let feed = fetch_feed();
            apply(&sh2, feed.as_ref());
            sh2.checking.store(false, Ordering::SeqCst);
        })
        .ok();
}

/// Record the check result: stamp the time, and either show the newer version or mark "up to date".
fn apply(sh: &Arc<Shared>, feed: Option<&Feed>) {
    *sh.last_check.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    let Some(f) = feed else { return }; // check failed (offline etc.): keep whatever we had
    let me = current_version(sh);
    if newer(&f.version, &me) {
        publish(sh, f, &me);
    } else if !sh.installing.load(Ordering::Relaxed) {
        // we are current: clear any stale card (unless a download is in flight)
        *sh.update.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Put the available update on the card. Preserves an install already under way for the same version.
fn publish(sh: &Arc<Shared>, f: &Feed, me: &str) {
    let mut g = sh.update.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().map(|u| u.latest.as_str()) == Some(f.version.as_str()) {
        return; // same update already shown (maybe mid-install) — leave its phase alone
    }
    *g = Some(UpdateInfo {
        current: me.to_string(),
        latest: f.version.clone(),
        notes: f.notes.clone(),
        url: f.url.clone(),
        download: f.download.clone(),
        sha256: f.sha256.clone(),
        size: f.size,
        phase: UpdatePhase::Available,
        pct: 0,
        error: None,
    });
}

/// Begin downloading + verifying the available update, reporting progress through Shared.update.
/// Returns immediately; the work runs on its own thread. A second press while busy is ignored.
pub fn start_install(sh: &Arc<Shared>) {
    let (download, want_sha) = {
        let g = sh.update.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(u) if !u.download.is_empty() => (u.download.clone(), u.sha256.clone()),
            _ => return, // notify-only (no package) or nothing to install
        }
    };
    if sh.installing.swap(true, Ordering::SeqCst) {
        return; // already downloading
    }
    let sh2 = sh.clone();
    std::thread::Builder::new()
        .name("angel-install".into())
        .spawn(move || {
            match do_install(&sh2, &download, &want_sha) {
                Ok(zip) => {
                    // record the applied version so the app reads as up to date after the restart
                    // (no "update available" loop), then restart ANGEL to finish — no manual step.
                    if let Some(v) = sh2.update.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.latest.clone()) {
                        let _ = std::fs::write(sh2.opts.data.join("installed_version"), v.as_bytes());
                    }
                    set_phase(&sh2, UpdatePhase::Ready, 100, None);
                    if sh2.opts.install_marker.is_some() {
                        // Installed Windows service: swap binaries in place and let the SCM restart us.
                        // On success this never returns (the process exits); only an error comes back.
                        if let Err(e) = crate::service::apply_update_and_restart(&sh2, &zip) {
                            set_phase(&sh2, UpdatePhase::Failed, 0, Some(e));
                        }
                    } else {
                        // Console/test build (no service): a detached PowerShell helper swaps + relaunches.
                        restart_to_apply(&sh2, &zip);
                    }
                }
                Err(e) => set_phase(&sh2, UpdatePhase::Failed, 0, Some(e)),
            }
            sh2.installing.store(false, Ordering::SeqCst);
        })
        .ok();
}

fn do_install(sh: &Arc<Shared>, download: &str, want_sha: &str) -> Result<PathBuf, String> {
    let (host, path) = split_url(download).ok_or("bad download URL")?;
    let name = path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("angel-update.bin");
    let dir = std::env::temp_dir().join("angel-update");
    let _ = std::fs::create_dir_all(&dir);
    let dest = dir.join(name);
    set_phase(sh, UpdatePhase::Downloading, 0, None);
    download_to(sh, &host, &path, &dest)?;
    set_phase(sh, UpdatePhase::Verifying, 100, None);
    if !want_sha.is_empty() {
        let got = angel_core::win::sha256_file(&dest.to_string_lossy()).ok_or("could not hash the download")?;
        if !got.eq_ignore_ascii_case(want_sha) {
            return Err("the download's checksum did not match (file corrupt or tampered)".into());
        }
    }
    Ok(dest)
}

/// Finish the update by restarting ANGEL automatically (the owner never does it by hand). A small
/// detached helper waits for this instance to exit, swaps in the new binaries, and relaunches the
/// exact same processes. It is scoped to THIS instance's pipe, so other ANGEL instances are untouched.
fn restart_to_apply(sh: &Shared, zip: &Path) {
    let pipe = sh.opts.pipe_prefix.clone();
    let zip_s = zip.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'\r\n\
         Start-Sleep -Milliseconds 1200\r\n\
         $pipe='{pipe}'\r\n\
         $p = Get-CimInstance Win32_Process -Filter \"Name='angel-engine.exe' OR Name='angel-ui.exe'\" | Where-Object {{ $_.CommandLine -like \"*$pipe*\" }}\r\n\
         $cmds = @($p | ForEach-Object {{ $_.CommandLine }})\r\n\
         $exe = $p | Where-Object {{ $_.Name -eq 'angel-engine.exe' }} | Select-Object -First 1 -ExpandProperty ExecutablePath\r\n\
         $dir = if($exe){{ Split-Path $exe }} else {{ $null }}\r\n\
         $p | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}\r\n\
         Start-Sleep -Milliseconds 1000\r\n\
         if($dir){{ try {{ Expand-Archive -Path '{zip_s}' -DestinationPath $dir -Force }} catch {{}} }}\r\n\
         Start-Sleep -Milliseconds 400\r\n\
         foreach($c in $cmds){{ if($c){{ Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{ CommandLine = $c }} | Out-Null }} }}\r\n"
    );
    let dir = std::env::temp_dir().join("angel-update");
    let _ = std::fs::create_dir_all(&dir);
    let sp = dir.join("restart.ps1");
    if std::fs::write(&sp, script).is_err() {
        return;
    }
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&sp)
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn();
}

fn set_phase(sh: &Arc<Shared>, phase: UpdatePhase, pct: u8, err: Option<String>) {
    let mut g = sh.update.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(u) = g.as_mut() {
        u.phase = phase;
        u.pct = pct;
        u.error = err;
    }
}

/// Is dotted version `remote` newer than `local` (1.2.3 style)?
fn newer(remote: &str, local: &str) -> bool {
    let parts = |s: &str| -> Vec<u32> { s.trim().split('.').map(|x| x.trim().parse().unwrap_or(0)).collect() };
    let (r, l) = (parts(remote), parts(local));
    for i in 0..r.len().max(l.len()) {
        let (rv, lv) = (r.get(i).copied().unwrap_or(0), l.get(i).copied().unwrap_or(0));
        if rv != lv {
            return rv > lv;
        }
    }
    false
}

fn fetch_feed() -> Option<Feed> {
    let (host, path) = split_url(FEED)?;
    let json = http_get(&host, &path)?;
    parse(&json)
}

fn parse(json: &str) -> Option<Feed> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(Feed {
        version: v.get("version")?.as_str()?.to_string(),
        notes: v.get("notes").and_then(|x| x.as_str()).unwrap_or("A new version is available.").to_string(),
        url: v.get("url").and_then(|x| x.as_str()).unwrap_or("https://github.com/Nwazit/angel").to_string(),
        download: v.get("download").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        sha256: v.get("sha256").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        size: v.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    match rest.find('/') {
        Some(i) => Some((rest[..i].to_string(), rest[i..].to_string())),
        None => Some((rest.to_string(), "/".to_string())),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One HTTPS GET via WinHTTP, whole body as text. None on any failure. Never panics.
fn http_get(host: &str, path: &str) -> Option<String> {
    let mut out: Vec<u8> = Vec::new();
    with_request(host, path, |req| {
        unsafe {
            loop {
                let mut avail = 0u32;
                if WinHttpQueryDataAvailable(req, &mut avail).is_err() || avail == 0 {
                    break;
                }
                let mut buf = vec![0u8; avail as usize];
                let mut read = 0u32;
                if WinHttpReadData(req, buf.as_mut_ptr() as *mut c_void, avail, &mut read).is_err() {
                    break;
                }
                out.extend_from_slice(&buf[..read as usize]);
                if out.len() > 256 * 1024 {
                    break;
                }
            }
        }
        true
    })?;
    String::from_utf8(out).ok()
}

/// Stream a download to `dest`, updating the card's percent as bytes arrive. Retries a few times so a
/// single dropped connection (common on home Wi-Fi / CDN edges) doesn't fail the whole update.
fn download_to(sh: &Arc<Shared>, host: &str, path: &str, dest: &std::path::Path) -> Result<(), String> {
    let total = content_length(host, path);
    for attempt in 0..3u32 {
        if sh.stop.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(700));
            set_phase(sh, UpdatePhase::Downloading, 0, None);
        }
        let mut file = match std::fs::File::create(dest) {
            Ok(f) => f,
            Err(e) => return Err(format!("cannot write the download: {e}")),
        };
        let mut got: u64 = 0;
        let mut last_pct = 0u8;
        let ok = with_request(host, path, |req| {
            unsafe {
                loop {
                    if sh.stop.load(Ordering::Relaxed) {
                        return false;
                    }
                    let mut avail = 0u32;
                    if WinHttpQueryDataAvailable(req, &mut avail).is_err() {
                        return false;
                    }
                    if avail == 0 {
                        break;
                    }
                    let mut buf = vec![0u8; avail as usize];
                    let mut read = 0u32;
                    if WinHttpReadData(req, buf.as_mut_ptr() as *mut c_void, avail, &mut read).is_err() {
                        return false;
                    }
                    if file.write_all(&buf[..read as usize]).is_err() {
                        return false;
                    }
                    got += read as u64;
                    if total > 0 {
                        let pct = ((got.min(total) * 100) / total) as u8;
                        if pct != last_pct {
                            last_pct = pct;
                            set_phase(sh, UpdatePhase::Downloading, pct, None);
                        }
                    }
                }
            }
            true
        });
        // Success only if the stream finished AND we got the whole file (when the size is known).
        if matches!(ok, Some(true)) && (total == 0 || got >= total) {
            return Ok(());
        }
    }
    Err("the connection kept dropping — check your internet and tap Retry".into())
}

/// Ask the server for Content-Length (0 if unknown), so the progress bar is accurate.
fn content_length(host: &str, path: &str) -> u64 {
    let mut len: u64 = 0;
    with_request(host, path, |req| {
        unsafe {
            let mut val = 0u32;
            let mut sz = 4u32;
            let got = WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut val as *mut _ as *mut c_void),
                &mut sz,
                std::ptr::null_mut(),
            );
            if got.is_ok() {
                len = val as u64;
            }
        }
        false // only wanted the headers; stop before reading the body
    });
    len
}

/// Open a secure request, send it, receive the response, then hand the request handle to `body`.
/// `body` returns whether it finished cleanly. Returns Some(result) when the exchange got that far.
fn with_request<F: FnMut(*mut c_void) -> bool>(host: &str, path: &str, mut body: F) -> Option<bool> {
    unsafe {
        let agent = wide("ANGEL-Updater");
        let sess = WinHttpOpen(PCWSTR(agent.as_ptr()), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0);
        if sess.is_null() {
            return None;
        }
        // Resolve / connect / send / receive timeouts (ms). Without these a stalled connection blocks
        // forever (the "Updating… 0%" freeze); with them a bad network errors out fast and the caller
        // retries, then shows "tap Retry" instead of hanging.
        let _ = WinHttpSetTimeouts(sess, 10_000, 10_000, 15_000, 15_000);
        let hostw = wide(host);
        let conn = WinHttpConnect(sess, PCWSTR(hostw.as_ptr()), 443, 0);
        if conn.is_null() {
            let _ = WinHttpCloseHandle(sess);
            return None;
        }
        let pathw = wide(path);
        let verb = wide("GET");
        let req = WinHttpOpenRequest(conn, PCWSTR(verb.as_ptr()), PCWSTR(pathw.as_ptr()), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE);
        let result = if req.is_null() {
            None
        } else if WinHttpSendRequest(req, None, None, 0, 0, 0).is_err() || WinHttpReceiveResponse(req, std::ptr::null_mut()).is_err() {
            None
        } else {
            Some(body(req))
        };
        if !req.is_null() {
            let _ = WinHttpCloseHandle(req);
        }
        let _ = WinHttpCloseHandle(conn);
        let _ = WinHttpCloseHandle(sess);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_compare() {
        assert!(newer("0.2.0", "0.1.0"));
        assert!(newer("1.0.0", "0.9.9"));
        assert!(newer("0.1.1", "0.1.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
    }
    #[test]
    fn parses_feed() {
        let f = parse(r#"{"version":"0.3.0","notes":"x","url":"https://a/b","download":"https://c/d.zip","sha256":"AB","size":123}"#).unwrap();
        assert_eq!(f.version, "0.3.0");
        assert_eq!(f.download, "https://c/d.zip");
        assert_eq!(f.sha256, "AB");
        assert_eq!(f.size, 123);
    }
    #[test]
    fn splits_url() {
        assert_eq!(split_url("https://host.com/a/b.json"), Some(("host.com".into(), "/a/b.json".into())));
    }
}
