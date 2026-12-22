//! Small UX preferences the owner controls from the alert itself: the chime on/off, and whether
//! alerts are minimised (kept in the tray, no pop-up window, while ANGEL keeps watching and logging).
//! These are comfort settings, NOT security switches, so they live in a plain file next to the spool
//! (no signing): turning the sound off or minimising the pop-up can never weaken detection.

use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
pub struct Prefs {
    /// play the alert chime when a new alert appears
    pub sound: bool,
    /// the pop-up is shrunk to a small chip that counts the waiting alerts, silently; one click opens it
    /// again. ANGEL still detects and logs everything
    pub minimized: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { sound: true, minimized: false }
    }
}

fn file() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("ANGEL").join("ui.cfg")
}

impl Prefs {
    pub fn load() -> Prefs {
        let mut p = Prefs::default();
        if let Ok(s) = std::fs::read_to_string(file()) {
            for line in s.lines() {
                match line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
                    Some(("sound", v)) => p.sound = v != "0" && !v.eq_ignore_ascii_case("false"),
                    Some(("minimized", v)) => p.minimized = v == "1" || v.eq_ignore_ascii_case("true"),
                    _ => {}
                }
            }
        }
        p
    }

    pub fn save(&self) {
        let f = file();
        if let Some(d) = f.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(f, format!("sound={}\nminimized={}\n", self.sound as u8, self.minimized as u8));
    }
}
