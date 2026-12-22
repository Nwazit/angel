//! Alerts waiting to be seen, one JSON file each, in the user's own folder. Dismissed ones move to seen\ (kept).

use angel_core::alert::Alert;
use std::path::{Path, PathBuf};

pub fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("ANGEL").join("spool")
}

pub fn put(dir: &Path, a: &Alert) {
    let _ = std::fs::create_dir_all(dir);
    let name = if a.seq > 0 { format!("{:012}.json", a.seq) } else { format!("local-{}.json", angel_core::now_secs()) };
    let _ = angel_core::write_atomic(&dir.join(name), &serde_json::to_vec_pretty(a).unwrap_or_default());
}

/// How many alerts wait to be seen.
pub fn count(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|rd| rd.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).count()).unwrap_or(0)
}

/// Waiting alerts, oldest first.
pub fn list(dir: &Path) -> Vec<(PathBuf, Alert)> {
    let mut v: Vec<(PathBuf, Alert)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
                .filter_map(|p| {
                    let a = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Alert>(&b).ok())?;
                    Some((p, a))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
    v
}

pub fn dismiss(p: &Path) {
    if let (Some(dir), Some(name)) = (p.parent(), p.file_name()) {
        let seen = dir.join("seen");
        let _ = std::fs::create_dir_all(&seen);
        let _ = std::fs::rename(p, seen.join(name));
    }
}
