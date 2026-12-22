//! THE BROWSER'S OWN THROWAWAY PROFILE. Many apps (automation tools, WebView2 apps) start a genuine
//! browser on an empty folder in Temp. That browser then creates its own cookie / password files
//! there: same names, same place as a thief's copy, but nothing of the owner's is in them.
//!
//! Quiet needs ALL of this, anything unclear = alert:
//!   - a browser program with a valid signature of its real maker is running NOW,
//!   - its one and only profile folder is that exact folder,
//!   - the file is in the exact spot the browser itself uses,
//!   - the file was born AFTER that browser started. A thief who copies your profile and then opens
//!     a genuine browser on the copy brings files that are older than the browser: that still alerts.
//! Only paths, dates and signatures are looked at. The files themselves are never opened.

use crate::detectors::{procs, reg};
use angel_core::win::{self, Sig};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The browser programs and who really signs them.
const MAKERS: &[(&str, &str)] = &[
    ("chrome.exe", "Google LLC"),
    ("msedge.exe", "Microsoft Corporation"),
    ("msedgewebview2.exe", "Microsoft Corporation"),
    ("brave.exe", "Brave Software, Inc."),
    ("vivaldi.exe", "Vivaldi Technologies AS"),
    ("opera.exe", "Opera Norway AS"),
];

/// 10 seconds in Windows file time.
const SETTLED: u64 = 10 * 10_000_000;

fn state() -> String {
    crate::hide!(b"local state")
}

/// Where a browser keeps its stores, seen from its profile folder.
fn places() -> Vec<String> {
    vec![
        state(),
        crate::hide!(b"default\\login data"),
        crate::hide!(b"default\\web data"),
        crate::hide!(b"default\\cookies"),
        crate::hide!(b"default\\network\\cookies"),
    ]
}

fn split_args(cmd: &str) -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::UI::Shell::CommandLineToArgvW;
    if cmd.trim().is_empty() {
        return vec![];
    }
    let w: Vec<u16> = cmd.encode_utf16().chain(Some(0)).collect();
    let mut n = 0i32;
    unsafe {
        let p = CommandLineToArgvW(PCWSTR(w.as_ptr()), &mut n);
        if p.is_null() {
            return vec![];
        }
        let v = (0..n as usize).map(|i| (*p.add(i)).to_string().unwrap_or_default()).collect();
        let _ = LocalFree(Some(HLOCAL(p as _)));
        v
    }
}

/// The profile folder a browser was started on. None = the normal one, a helper process, or a command
/// line that names two different folders (a way to show one and use the other).
fn profile_of(cmd: &str) -> Option<PathBuf> {
    let mut dir: Option<String> = None;
    for a in split_args(cmd).into_iter().skip(1) {
        let Some(s) = a.trim().strip_prefix("--").or_else(|| a.trim().strip_prefix(['-', '/'])) else { continue };
        let (k, v) = s.split_once('=').unwrap_or((s, ""));
        match k.to_ascii_lowercase().as_str() {
            "type" => return None,
            "user-data-dir" => {
                if dir.as_deref().is_some_and(|d| d != v) {
                    return None;
                }
                dir = Some(v.to_string());
            }
            _ => {}
        }
    }
    let p = PathBuf::from(dir?);
    p.is_absolute().then_some(p)
}

/// The real folder behind a path (links and short names resolved), lower-case.
fn real(p: &Path) -> Option<String> {
    Some(std::fs::canonicalize(p).ok()?.to_string_lossy().to_lowercase().trim_end_matches('\\').to_string())
}

fn genuine(path: &str) -> bool {
    let name = win::file_name(path).to_ascii_lowercase();
    MAKERS.iter().any(|(n, by)| *n == name && matches!(win::signature_cached(path), Sig::Valid(s) if s == *by))
}

/// (its real profile folder, when it started) of a genuine browser process.
fn browser(pid: u32) -> Option<(String, u64)> {
    let dir = real(&profile_of(&reg::command_line(pid)?)?)?;
    genuine(&win::process_path(pid)?).then_some(())?;
    Some((dir, win::process_started(pid)?))
}

/// Split a store file into (profile folder, spot inside it) when it sits where a browser puts it.
fn spot(path: &str) -> Option<(PathBuf, String)> {
    let l = path.to_ascii_lowercase();
    // longest first: "default\network\cookies" before "default\cookies"
    let mut all = places();
    all.sort_by_key(|p| std::cmp::Reverse(p.len()));
    let s = all.into_iter().find(|s| l.ends_with(&format!("\\{s}")))?;
    Some((PathBuf::from(&path[..path.len() - s.len() - 1]), s))
}

/// Did the browser make this file? `born` = the file, `started` = the browser, `now` = this moment.
fn made_by_it(place: &str, born: u64, started: u64, now: u64) -> bool {
    // the state file is replaced every few minutes and keeps its first birth date: in a folder that is
    // used again it is older than the browser, so there a browser that is already settled is enough
    born >= started || (place == state() && now.saturating_sub(started) > SETTLED)
}

fn now() -> u64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    d.as_nanos() as u64 / 100 + 116_444_736_000_000_000
}

/// A store file that just appeared: did a genuine running browser make it in its own profile?
pub fn made_by_browser(path: &str) -> bool {
    let at = now();
    let Some((root, place)) = spot(path) else { return false };
    let (Some(root), Ok(born)) = (real(&root), std::fs::metadata(path).map(|m| m.creation_time())) else { return false };
    procs::snapshot()
        .values()
        .filter(|p| MAKERS.iter().any(|(n, _)| p.name.eq_ignore_ascii_case(n)))
        .filter_map(|p| browser(p.pid))
        .any(|(dir, started)| dir == root && made_by_it(&place, born, started, at))
}

/// Any profile sub-folder with a store file older than the browser = somebody's logins were brought in.
fn brought_in(root: &Path, started: u64) -> bool {
    let old = |p: PathBuf| std::fs::metadata(p).is_ok_and(|m| m.creation_time() < started);
    let mut inside = places();
    inside.retain(|p| p.starts_with("default\\"));
    if old(root.join(state())) {
        return true;
    }
    let Ok(rd) = std::fs::read_dir(root) else { return true };
    rd.flatten().any(|e| inside.iter().any(|p| old(e.path().join(&p["default\\".len()..]))))
}

/// Is this a genuine browser on an empty Temp profile it made itself? Its debug door shows nothing of
/// the owner's.
pub fn empty_browser(pid: u32) -> bool {
    let Some((dir, started)) = browser(pid) else { return false };
    let temp = dir.contains("\\appdata\\local\\temp\\") || dir.contains("\\windows\\temp\\");
    temp && !brought_in(Path::new(&dir), started)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_profile_folder_like_the_browser_does() {
        let p = |c: &str| profile_of(c).map(|p| p.to_string_lossy().to_string());
        assert_eq!(p(r#""C:\a b\chrome.exe" --headless "--user-data-dir=C:\T\my dir" about:blank"#).as_deref(), Some(r"C:\T\my dir"));
        assert_eq!(p(r#"chrome.exe --user-data-dir="C:\T\my dir""#).as_deref(), Some(r"C:\T\my dir"));
        assert_eq!(p(r"chrome.exe about:blank"), None);
        assert_eq!(p(r"chrome.exe --user-data-dir=here"), None);
        assert_eq!(p(r"chrome.exe --type=renderer --user-data-dir=C:\T\x"), None);
        // two folders: one shown, the other used
        assert_eq!(p(r"chrome.exe --user-data-dir=C:\T\x --user-data-dir=C:\Real"), None);
        assert_eq!(p(r"chrome.exe --user-data-dir=C:\T\x /User-Data-Dir=C:\Real"), None);
        // hidden inside another argument: not a switch
        assert_eq!(p(r#"chrome.exe "--note=1 --user-data-dir=C:\T\x""#), None);
    }

    #[test]
    fn only_the_browsers_own_spots() {
        let s = |p: &str| spot(p).map(|(r, s)| (r.to_string_lossy().to_string(), s));
        assert_eq!(s(r"C:\T\x\Local State"), Some((r"C:\T\x".into(), "local state".into())));
        assert_eq!(s(r"C:\T\x\Default\Network\Cookies"), Some((r"C:\T\x".into(), r"default\network\cookies".into())));
        assert_eq!(s(r"C:\T\x\Login Data"), None);
        assert_eq!(s(r"C:\T\x\loot\Login Data"), None);
        assert_eq!(s(r"C:\T\x\wallet.dat"), None);
    }

    #[test]
    fn a_file_older_than_the_browser_was_brought_in() {
        let (start, s) = (1_000_000_000_000u64, 10_000_000u64);
        assert!(made_by_it(r"default\login data", start + 1, start, start + s));
        assert!(!made_by_it(r"default\login data", start - 1, start, start + 100 * s), "copied before the browser opened");
        assert!(!made_by_it("local state", start - 1, start, start + s), "copied, then a browser opened on it");
        assert!(made_by_it("local state", start - 1, start, start + 60 * s), "a used folder: the browser saves its state");
    }

    #[test]
    fn no_genuine_browser_means_alert() {
        let d = std::env::temp_dir().join(format!("angel-own-{}", std::process::id()));
        std::fs::create_dir_all(d.join("Default")).unwrap();
        for f in ["Local State", r"Default\Login Data"] {
            std::fs::write(d.join(f), "decoy").unwrap();
            assert!(!made_by_browser(&d.join(f).to_string_lossy()));
        }
        assert!(!empty_browser(std::process::id()), "this test is not a browser");
        assert!(brought_in(&d, now() + 1));
        assert!(!brought_in(&d, 1));
        assert!(brought_in(&d.join("gone"), 1), "cannot look = alert");
        let _ = std::fs::remove_dir_all(&d);
    }
}
