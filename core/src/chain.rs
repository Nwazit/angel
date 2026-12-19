//! Append-only alert log, hash-chained and signed (HMAC-SHA256 with ANGEL's secret key).
//! Each line = {seq, prev, mac, alert}; mac = HMAC(key, prev | seq | alert-json).
//! A separate signed "head" file stores the last seq + mac, so deleting the last lines is caught too.
//! Editing, deleting, re-ordering or inserting lines, or cutting the end off, is detected on open.
//! A broken log is never deleted: it is renamed (kept as evidence) and a new chain starts.

use crate::alert::Alert;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Record {
    seq: u64,
    prev: String,
    mac: String,
    alert: Alert,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Head {
    seq: u64,
    last: String,
    mac: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Finding {
    /// A line is not valid JSON / not a record.
    BadLine { line: usize },
    /// The line's signature does not match its content (edited).
    BadMac { line: usize, seq: u64 },
    /// The chain link is wrong (line deleted, inserted or moved).
    BrokenLink { line: usize, seq: u64 },
    /// The log is shorter than the signed head says (last lines deleted).
    Truncated { head_seq: u64, log_seq: u64 },
    /// The head file is missing or forged while the log has records.
    HeadInvalid,
    /// The last line was cut in the middle (crash or tampering).
    TornTail { line: usize },
}

impl Finding {
    pub fn describe(&self) -> String {
        match self {
            Finding::BadLine { line } => format!("log line {line} is not a valid record (edited)"),
            Finding::BadMac { line, seq } => format!("log line {line} (alert #{seq}) was edited: signature mismatch"),
            Finding::BrokenLink { line, seq } => format!("log chain broken at line {line} (alert #{seq}): a line was deleted, inserted or moved"),
            Finding::Truncated { head_seq, log_seq } => format!("log was cut: it ends at alert #{log_seq} but #{head_seq} was written"),
            Finding::HeadInvalid => "log head file is missing or forged".into(),
            Finding::TornTail { line } => format!("log line {line} is cut in the middle (crash or tampering)"),
        }
    }
}

pub struct Report {
    pub records: u64,
    pub last_seq: u64,
    pub last_mac: String,
    pub findings: Vec<Finding>,
}

pub struct Chain {
    path: PathBuf,
    head_path: PathBuf,
    key: Vec<u8>,
    seq: u64,
    last: String,
    file: File,
}

fn mac_hex(key: &[u8], parts: &[&[u8]]) -> String {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac key");
    for p in parts {
        m.update(p);
        m.update(b"|");
    }
    hex::encode(m.finalize().into_bytes())
}

fn record_mac(key: &[u8], prev: &str, seq: u64, alert: &Alert) -> String {
    let aj = serde_json::to_vec(alert).unwrap_or_default();
    mac_hex(key, &[prev.as_bytes(), seq.to_string().as_bytes(), &aj])
}

fn head_mac(key: &[u8], seq: u64, last: &str) -> String {
    mac_hex(key, &[b"head", seq.to_string().as_bytes(), last.as_bytes()])
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Check a log file without changing anything.
pub fn verify(path: &Path, head_path: &Path, key: &[u8]) -> Report {
    let mut rep = Report { records: 0, last_seq: 0, last_mac: GENESIS.into(), findings: vec![] };
    let mut prev = GENESIS.to_string();
    if let Ok(f) = File::open(path) {
        let mut rd = BufReader::new(f);
        let mut buf = Vec::new();
        let mut line_no = 0usize;
        loop {
            buf.clear();
            match rd.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            line_no += 1;
            let complete = buf.last() == Some(&b'\n');
            let text = String::from_utf8_lossy(&buf);
            let text = text.trim();
            if text.is_empty() {
                continue;
            }
            let rec: Record = match serde_json::from_str(text) {
                Ok(r) => r,
                Err(_) => {
                    rep.findings.push(if complete { Finding::BadLine { line: line_no } } else { Finding::TornTail { line: line_no } });
                    if rep.findings.len() > 50 { break; }
                    continue;
                }
            };
            let want = record_mac(key, &rec.prev, rec.seq, &rec.alert);
            if !ct_eq(&want, &rec.mac) || rec.alert.seq != rec.seq {
                rep.findings.push(Finding::BadMac { line: line_no, seq: rec.seq });
            } else if rec.prev != prev || (rep.records > 0 && rec.seq != rep.last_seq + 1) {
                rep.findings.push(Finding::BrokenLink { line: line_no, seq: rec.seq });
            }
            prev = rec.mac.clone();
            rep.records += 1;
            rep.last_seq = rec.seq;
            rep.last_mac = rec.mac;
            if rep.findings.len() > 50 { break; }
        }
    }
    // the signed head must match the end of the log
    match std::fs::read(head_path).ok().and_then(|b| serde_json::from_slice::<Head>(&b).ok()) {
        Some(h) if ct_eq(&head_mac(key, h.seq, &h.last), &h.mac) => {
            if h.seq > rep.last_seq {
                rep.findings.push(Finding::Truncated { head_seq: h.seq, log_seq: rep.last_seq });
            } else if h.seq == rep.last_seq && h.last != rep.last_mac && rep.findings.is_empty() {
                rep.findings.push(Finding::BrokenLink { line: 0, seq: h.seq });
            }
        }
        Some(_) => rep.findings.push(Finding::HeadInvalid),
        None => {
            if rep.records > 0 {
                rep.findings.push(Finding::HeadInvalid);
            }
        }
    }
    rep
}

impl Chain {
    /// Open (or create) the log in `dir`. Returns the chain and what was found wrong (if anything).
    pub fn open(dir: &Path, key: &[u8]) -> std::io::Result<(Chain, Vec<Finding>, Option<PathBuf>)> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("alerts.log");
        let head_path = dir.join("alerts.head");
        let rep = verify(&path, &head_path, key);
        let mut kept = None;
        let (seq, last) = if rep.findings.is_empty() {
            (rep.last_seq, rep.last_mac.clone())
        } else {
            // keep the broken log as evidence, start a new chain (seq keeps counting up)
            let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let ev = dir.join(format!("alerts-TAMPERED-{stamp}.log"));
            if path.exists() {
                std::fs::rename(&path, &ev)?;
                kept = Some(ev.clone());
            }
            let hs = std::fs::read(&head_path).ok().and_then(|b| serde_json::from_slice::<Head>(&b).ok()).map(|h| h.seq).unwrap_or(0);
            (rep.last_seq.max(hs), GENESIS.to_string())
        };
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut c = Chain { path, head_path, key: key.to_vec(), seq, last, file };
        if !rep.findings.is_empty() {
            c.write_head()?;
        }
        Ok((c, rep.findings, kept))
    }

    fn write_head(&mut self) -> std::io::Result<()> {
        let h = Head { seq: self.seq, last: self.last.clone(), mac: head_mac(&self.key, self.seq, &self.last) };
        crate::write_atomic(&self.head_path, &serde_json::to_vec(&h).unwrap())
    }

    /// Store an alert: gives it its seq number and time, signs it, links it, writes it to disk.
    pub fn append(&mut self, mut alert: Alert) -> std::io::Result<Alert> {
        let seq = self.seq + 1;
        alert.seq = seq;
        if alert.time.is_empty() {
            alert.time = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false); // ms: reaction times can be measured
        }
        let mac = record_mac(&self.key, &self.last, seq, &alert);
        let rec = Record { seq, prev: self.last.clone(), mac: mac.clone(), alert: alert.clone() };
        let mut line = serde_json::to_vec(&rec).unwrap();
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.flush()?;
        self.seq = seq;
        self.last = mac;
        self.write_head()?;
        Ok(alert)
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn verify_now(&self) -> Report {
        verify(&self.path, &self.head_path, &self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{Category, Severity};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("angel-test-chain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn fill(dir: &Path, n: u64) {
        let (mut c, f, _) = Chain::open(dir, KEY).unwrap();
        assert!(f.is_empty());
        for i in 0..n {
            c.append(Alert::new(Category::SelfTest, Severity::Medium, format!("alert {i}"))).unwrap();
        }
    }
    fn lines(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("alerts.log")).unwrap().lines().map(String::from).collect()
    }
    fn put(dir: &Path, l: &[String]) {
        std::fs::write(dir.join("alerts.log"), l.join("\n") + "\n").unwrap();
    }
    fn check(dir: &Path) -> Vec<Finding> {
        verify(&dir.join("alerts.log"), &dir.join("alerts.head"), KEY).findings
    }

    #[test]
    fn clean_log_verifies_and_reopens() {
        let d = tmp("clean");
        fill(&d, 5);
        assert!(check(&d).is_empty());
        let (mut c, f, _) = Chain::open(&d, KEY).unwrap();
        assert!(f.is_empty());
        assert_eq!(c.seq(), 5);
        let a = c.append(Alert::new(Category::SelfTest, Severity::High, "six")).unwrap();
        assert_eq!(a.seq, 6);
        assert!(check(&d).is_empty());
    }

    #[test]
    fn reinstall_keeps_history_only_with_the_same_key() {
        // The installed-app reinstall path: the log is kept, and ANGEL reuses the old secret.key.
        let d = tmp("reinstall");
        fill(&d, 7);
        // reinstall with the SAME key -> the 7 saved alerts verify and the chain just continues.
        let (c, f, kept) = Chain::open(&d, KEY).unwrap();
        assert!(f.is_empty() && kept.is_none(), "same key must keep the history");
        assert_eq!(c.seq(), 7);
        assert_eq!(super::Chain::open(&d, KEY).unwrap().0.path().file_name().unwrap(), "alerts.log");
        // a DIFFERENT key (the old bug: mint a fresh key each install) fails to verify and the log is
        // set aside as TAMPERED evidence -> the history disappears from the app. This is what we fixed.
        let other = b"ffffffffffffffffffffffffffffffff";
        let (_c2, f2, kept2) = Chain::open(&d, other).unwrap();
        assert!(!f2.is_empty() && kept2.is_some(), "a new key loses the history");
    }

    #[test]
    fn edited_line_is_caught() {
        let d = tmp("edit");
        fill(&d, 4);
        let mut l = lines(&d);
        l[1] = l[1].replace("alert 1", "harmless");
        put(&d, &l);
        assert!(matches!(check(&d)[0], Finding::BadMac { line: 2, .. }));
    }

    #[test]
    fn deleted_middle_line_is_caught() {
        let d = tmp("delmid");
        fill(&d, 4);
        let mut l = lines(&d);
        l.remove(2);
        put(&d, &l);
        assert!(check(&d).iter().any(|f| matches!(f, Finding::BrokenLink { .. })));
    }

    #[test]
    fn deleted_last_lines_are_caught() {
        let d = tmp("trunc");
        fill(&d, 5);
        let mut l = lines(&d);
        l.truncate(3);
        put(&d, &l);
        assert!(check(&d).contains(&Finding::Truncated { head_seq: 5, log_seq: 3 }));
    }

    #[test]
    fn swapped_lines_are_caught() {
        let d = tmp("swap");
        fill(&d, 4);
        let mut l = lines(&d);
        l.swap(1, 2);
        put(&d, &l);
        assert!(check(&d).iter().any(|f| matches!(f, Finding::BrokenLink { .. })));
    }

    #[test]
    fn wiped_log_is_caught() {
        let d = tmp("wipe");
        fill(&d, 3);
        std::fs::write(d.join("alerts.log"), "").unwrap();
        assert!(check(&d).contains(&Finding::Truncated { head_seq: 3, log_seq: 0 }));
    }

    #[test]
    fn forged_head_and_wrong_key_are_caught() {
        let d = tmp("head");
        fill(&d, 2);
        std::fs::write(d.join("alerts.head"), r#"{"seq":0,"last":"x","mac":"y"}"#).unwrap();
        assert!(check(&d).contains(&Finding::HeadInvalid));
        let d2 = tmp("key");
        fill(&d2, 2);
        let f = verify(&d2.join("alerts.log"), &d2.join("alerts.head"), b"another key, attacker made it!!");
        assert!(!f.findings.is_empty());
    }

    #[test]
    fn garbage_and_torn_tail_are_caught() {
        let d = tmp("garbage");
        fill(&d, 2);
        let mut raw = std::fs::read(d.join("alerts.log")).unwrap();
        raw.extend_from_slice(b"{\"seq\":3,\"pre");
        std::fs::write(d.join("alerts.log"), &raw).unwrap();
        assert!(check(&d).iter().any(|f| matches!(f, Finding::TornTail { .. })));
        let d2 = tmp("garbage2");
        fill(&d2, 2);
        let mut l = lines(&d2);
        l.insert(1, "\u{0}\u{1}not json at all".into());
        put(&d2, &l);
        assert!(check(&d2).iter().any(|f| matches!(f, Finding::BadLine { line: 2 })));
    }

    #[test]
    fn tampered_log_is_kept_as_evidence_and_new_chain_continues() {
        let d = tmp("evidence");
        fill(&d, 3);
        let mut l = lines(&d);
        l[0] = l[0].replace("alert 0", "nothing");
        put(&d, &l);
        let (mut c, f, kept) = Chain::open(&d, KEY).unwrap();
        assert!(!f.is_empty());
        let kept = kept.expect("evidence file");
        assert!(kept.exists(), "broken log must be kept, never deleted");
        let a = c.append(Alert::new(Category::AgentTamper, Severity::Critical, "log tampered")).unwrap();
        assert_eq!(a.seq, 4, "numbering keeps counting after tamper");
        assert!(check(&d).is_empty(), "new chain is clean");
    }

    #[test]
    fn huge_text_is_clipped() {
        let a = Alert::new(Category::SelfTest, Severity::Medium, "x".repeat(100_000)).detail("é".repeat(100_000));
        assert!(a.headline.len() <= 310 && a.detail.len() <= 4010);
    }
}
