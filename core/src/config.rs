//! Module switches, how often each check runs, and how hard ANGEL may work ("scan load").
//! Stored signed (HMAC) so a program that edits the file to switch a module off is caught.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::Path;

/// How often a check runs: 0 = fast (x0.5), 1 = normal, 2 = light (x3).
pub const FREQ_NAMES: [&str; 3] = ["Fast", "Normal", "Light"];
/// Scan load: 0 = light (idle priority, few files per round), 1 = balanced, 2 = full.
pub const LOAD_NAMES: [&str; 3] = ["Light", "Balanced", "Full"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub modules: BTreeMap<String, bool>,
    /// module -> frequency level (missing = 1 normal)
    pub freq: BTreeMap<String, u8>,
    pub load: u8,
}

fn one() -> u8 {
    1
}

#[derive(Serialize, Deserialize)]
struct Stored {
    modules: BTreeMap<String, bool>,
    #[serde(default)]
    freq: BTreeMap<String, u8>,
    #[serde(default = "one")]
    load: u8,
    mac: String,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Problem {
    /// The file is not readable JSON.
    Corrupt,
    /// The file was changed by someone other than ANGEL (signature mismatch).
    Forged,
}

impl Default for Config {
    /// Safe default: every module ON, normal frequency, balanced load.
    fn default() -> Self {
        Config { modules: crate::MODULES.iter().map(|m| (m.0.to_string(), true)).collect(), freq: BTreeMap::new(), load: 1 }
    }
}

fn sign(key: &[u8], modules: &BTreeMap<String, bool>, freq: &BTreeMap<String, u8>, load: u8) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("key");
    m.update(b"angel-config|");
    m.update(&serde_json::to_vec(modules).unwrap());
    // older files only signed the switches: defaults keep that exact signature
    if !freq.is_empty() || load != 1 {
        m.update(b"|freq|");
        m.update(&serde_json::to_vec(freq).unwrap());
        m.update(format!("|load|{load}").as_bytes());
    }
    hex::encode(m.finalize().into_bytes())
}

impl Config {
    /// Load. Missing file = defaults (first run). Broken or forged file = defaults (all ON) + the problem.
    pub fn load(path: &Path, key: &[u8]) -> (Config, Option<Problem>) {
        let raw = match std::fs::read(path) {
            Ok(r) => r,
            Err(_) => return (Config::default(), None),
        };
        let st: Stored = match serde_json::from_slice(&raw) {
            Ok(s) => s,
            Err(_) => return (Config::default(), Some(Problem::Corrupt)),
        };
        let want = sign(key, &st.modules, &st.freq, st.load);
        if want.len() != st.mac.len() || want.bytes().zip(st.mac.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) != 0 {
            return (Config::default(), Some(Problem::Forged));
        }
        let mut c = Config::default();
        for (k, v) in st.modules {
            if crate::module_known(&k) {
                c.modules.insert(k, v); // unknown keys are ignored
            }
        }
        for (k, v) in st.freq {
            if crate::module_known(&k) && v <= 2 {
                c.freq.insert(k, v);
            }
        }
        c.load = st.load.min(2);
        (c, None)
    }

    pub fn save(&self, path: &Path, key: &[u8]) -> std::io::Result<()> {
        let st = Stored { modules: self.modules.clone(), freq: self.freq.clone(), load: self.load, mac: sign(key, &self.modules, &self.freq, self.load) };
        crate::write_atomic(path, &serde_json::to_vec_pretty(&st).unwrap())
    }

    pub fn enabled(&self, module: &str) -> bool {
        self.modules.get(module).copied().unwrap_or(false)
    }

    /// Returns false for an unknown module name.
    pub fn set(&mut self, module: &str, on: bool) -> bool {
        if !crate::module_known(module) {
            return false;
        }
        self.modules.insert(module.to_string(), on);
        true
    }

    pub fn freq(&self, module: &str) -> u8 {
        self.freq.get(module).copied().unwrap_or(1)
    }

    pub fn set_freq(&mut self, module: &str, level: u8) -> bool {
        if !crate::module_known(module) || level > 2 {
            return false;
        }
        if level == 1 {
            self.freq.remove(module);
        } else {
            self.freq.insert(module.to_string(), level);
        }
        true
    }

    pub fn set_load(&mut self, level: u8) -> bool {
        if level > 2 {
            return false;
        }
        self.load = level;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &[u8] = b"config-test-key-config-test-key!";

    fn p(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("angel-test-cfg-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.join("config.json")
    }

    #[test]
    fn missing_file_means_all_on() {
        let (c, pr) = Config::load(&p("missing").with_file_name("nope.json"), KEY);
        assert!(pr.is_none());
        assert!(crate::MODULES.iter().all(|m| c.enabled(m.0)));
        assert_eq!((c.freq("ports"), c.load), (1, 1));
    }

    #[test]
    fn roundtrip_keeps_switches() {
        let f = p("rt");
        let mut c = Config::default();
        assert!(c.set("clipboard", false));
        assert!(!c.set("not_a_module", true));
        assert!(c.set_freq("ports", 0) && c.set_freq("persistence", 2) && !c.set_freq("ports", 7));
        assert!(c.set_load(0) && !c.set_load(3));
        c.save(&f, KEY).unwrap();
        let (c2, pr) = Config::load(&f, KEY);
        assert!(pr.is_none());
        assert!(!c2.enabled("clipboard") && c2.enabled("ports"));
        assert!(!c2.enabled("not_a_module"));
        assert_eq!((c2.freq("ports"), c2.freq("persistence"), c2.freq("accounts"), c2.load), (0, 2, 1, 0));
    }

    #[test]
    fn old_files_still_verify() {
        // a file written by v0.1 before frequencies existed: no freq / load fields
        let f = p("old");
        let mut c = Config::default();
        c.set("tokens", false);
        let mac = sign(KEY, &c.modules, &BTreeMap::new(), 1);
        std::fs::write(&f, serde_json::to_vec(&serde_json::json!({ "modules": c.modules, "mac": mac })).unwrap()).unwrap();
        let (c2, pr) = Config::load(&f, KEY);
        assert!(pr.is_none());
        assert!(!c2.enabled("tokens"));
    }

    #[test]
    fn hand_edit_to_switch_off_is_forged() {
        let f = p("forge");
        Config::default().save(&f, KEY).unwrap();
        let s = std::fs::read_to_string(&f).unwrap().replace("\"tokens\": true", "\"tokens\": false");
        std::fs::write(&f, s).unwrap();
        let (c, pr) = Config::load(&f, KEY);
        assert_eq!(pr, Some(Problem::Forged));
        assert!(c.enabled("tokens"), "forged file falls back to ALL ON");
        // making a check "light" by hand is forged too
        let mut c = Config::default();
        c.set_freq("ports", 0);
        c.save(&f, KEY).unwrap();
        let s = std::fs::read_to_string(&f).unwrap().replace("\"ports\": 0", "\"ports\": 2");
        std::fs::write(&f, s).unwrap();
        assert_eq!(Config::load(&f, KEY).1, Some(Problem::Forged));
    }

    #[test]
    fn garbage_file_is_corrupt_all_on() {
        let f = p("garbage");
        std::fs::write(&f, b"\xff\xfe garbage {{{").unwrap();
        let (c, pr) = Config::load(&f, KEY);
        assert_eq!(pr, Some(Problem::Corrupt));
        assert!(c.enabled("ports"));
    }
}
