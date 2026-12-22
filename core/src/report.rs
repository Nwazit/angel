//! The whole story of one alert as plain text: what the "Copy full analysis" buttons put on the clipboard.

use crate::alert::Alert;

/// Names of the evidence parts other code looks up again.
pub const COMMAND: &str = "Command executed";
pub const SCRIPT_FILE: &str = "Script file it runs";

impl Alert {
    /// One evidence part by its name.
    pub fn part(&self, name: &str) -> Option<&str> {
        self.evidence.iter().find(|e| e.0 == name).map(|e| e.1.as_str())
    }

    /// Add an evidence part (empty text and repeats are left out).
    pub fn evidence(mut self, name: &str, text: impl Into<String>) -> Self {
        self.add_evidence(name, text);
        self
    }

    pub fn add_evidence(&mut self, name: &str, text: impl Into<String>) {
        let t = text.into();
        if !t.trim().is_empty() && self.part(name).is_none() {
            self.evidence.push((name.to_string(), cut(t.trim_end(), 16_000)));
        }
    }

    /// Everything ANGEL knows about this alert. `extra` = parts only the reader's side can add.
    pub fn report(&self, extra: &[(String, String)]) -> String {
        let mut o = format!("ANGEL - FULL ANALYSIS\nAlert #{} | {} | {}\n", self.seq, format!("{:?}", self.severity).to_uppercase(), self.category.title());
        let time: String = self.time.chars().take(19).collect();
        o += &format!("Time: {}\n", time.replace('T', " "));
        let mut part = |name: &str, text: &str| {
            if !text.trim().is_empty() {
                o += &format!("\n=== {} ===\n{}\n", name.to_uppercase(), text.trim_end());
            }
        };
        part("What happened", &self.headline);
        part("What ANGEL found", &self.detail);
        let mut facts = String::new();
        let mut fact = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                facts += &format!("{k}: {v}\n");
            }
        };
        fact("Program", self.process.clone());
        fact("Process ID", self.pid.map(|p| p.to_string()));
        fact("Path", self.path.clone());
        fact("Signed by", self.signer.clone());
        fact("SHA-256", self.sha256.clone());
        fact("Account", self.account.clone());
        fact("Registry", self.inspect.as_deref().and_then(|i| i.strip_prefix("reg:")).map(String::from));
        part("The program / file", &facts);
        for (k, v) in self.evidence.iter().chain(extra) {
            part(k, v);
        }
        if self.evidence.is_empty() {
            part("Event tree and commands", "Not recorded for this alert: it names no running program, or an older ANGEL saved it.");
        }
        o
    }
}

/// Cut over-long text and say so.
pub fn cut(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    format!("{}... [cut: {n} characters in total]", s.chars().take(max).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{Category, Severity};

    #[test]
    fn the_report_holds_everything() {
        let mut a = Alert::new(Category::SilentScript, Severity::Critical, "Hidden script running: powershell.exe")
            .detail("Why it matters: x")
            .path(r"C:\Windows\powershell.exe")
            .process("powershell.exe")
            .pid(42)
            .evidence(COMMAND, "powershell -w hidden -enc AAAA")
            .evidence(COMMAND, "a repeat")
            .evidence("Event tree", "explorer.exe\n  powershell.exe")
            .evidence("Empty", "  ");
        a.seq = 7;
        let r = a.report(&[("Script content".into(), "whoami".into())]);
        for w in ["Alert #7 | CRITICAL | SILENT SCRIPT", "Hidden script running", "Why it matters", "Process ID: 42", r"C:\Windows\powershell.exe", "=== COMMAND EXECUTED ===\npowershell -w hidden -enc AAAA", "explorer.exe\n  powershell.exe", "=== SCRIPT CONTENT ===\nwhoami"] {
            assert!(r.contains(w), "missing {w:?} in\n{r}");
        }
        assert!(!r.contains("a repeat") && !r.contains("EMPTY") && !r.contains("Not recorded"));
    }

    #[test]
    fn old_log_records_stay_byte_identical() {
        // the log is signed over this JSON: an alert without evidence must not gain a field
        let a = Alert::new(Category::SelfTest, Severity::Medium, "x");
        assert!(!serde_json::to_string(&a).unwrap().contains("evidence"));
        assert!(a.report(&[]).contains("Not recorded"));
    }

    #[test]
    fn long_text_is_cut_and_says_so() {
        let a = Alert::new(Category::SelfTest, Severity::Medium, "x").evidence(COMMAND, "é".repeat(50_000));
        assert!(a.part(COMMAND).unwrap().ends_with("[cut: 50000 characters in total]"));
    }
}
