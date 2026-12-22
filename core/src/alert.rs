use serde::{Deserialize, Serialize};

/// The attack type. It is the big red title of the pop-up.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    BackdoorPort,
    RemoteDesktop,
    ClipboardHijack,
    Persistence,
    HiddenAccount,
    SilentScript,
    BrowserExtension,
    WalletFile,
    TokenTheft,
    DnsProxy,
    /// A program is talking to the outside in a way malware does (C2 beacon, backdoor port, scanning).
    NetworkCallout,
    /// Someone attacked ANGEL itself (killed it, edited its log/config, guessed the password).
    AgentTamper,
    /// Test alert asked for by the owner.
    SelfTest,
    /// Found by a scan the owner started.
    SuspiciousFile,
    /// A newer ANGEL version is available (friendly notice, not an attack).
    UpdateAvailable,
}

impl Category {
    pub fn title(self) -> &'static str {
        match self {
            Category::BackdoorPort => "BACKDOOR PORT",
            Category::RemoteDesktop => "REMOTE DESKTOP",
            Category::ClipboardHijack => "CLIPBOARD HIJACK",
            Category::Persistence => "PERSISTENCE",
            Category::HiddenAccount => "HIDDEN ACCOUNT / RDP OPENED",
            Category::SilentScript => "SILENT SCRIPT",
            Category::BrowserExtension => "BROWSER EXTENSION",
            Category::WalletFile => "WALLET FILE ACCESS",
            Category::TokenTheft => "TOKEN THEFT",
            Category::DnsProxy => "DNS / PROXY HIJACK",
            Category::NetworkCallout => "NETWORK CALL-OUT",
            Category::AgentTamper => "ANGEL UNDER ATTACK",
            Category::SelfTest => "TEST ALERT",
            Category::SuspiciousFile => "SUSPICIOUS FILE",
            Category::UpdateAvailable => "UPDATE AVAILABLE",
        }
    }

    /// The module switch that produces this category (None = always on, ANGEL itself).
    pub fn module(self) -> Option<&'static str> {
        Some(match self {
            Category::BackdoorPort => "ports",
            Category::RemoteDesktop => "remote_desktop",
            Category::ClipboardHijack => "clipboard",
            Category::Persistence => "persistence",
            Category::HiddenAccount => "accounts",
            Category::SilentScript => "silent_exec",
            Category::BrowserExtension => "extensions",
            Category::WalletFile => "wallet_files",
            Category::TokenTheft => "tokens",
            Category::DnsProxy => "dns_proxy",
            Category::NetworkCallout => "network",
            Category::UpdateAvailable => "updates",
            Category::AgentTamper | Category::SelfTest | Category::SuspiciousFile => return None,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
}

/// One finding. ANGEL only reports it; it never touches the file or the process.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Alert {
    /// Set by the log when stored (1, 2, 3 ...).
    #[serde(default)]
    pub seq: u64,
    /// Local time, RFC 3339.
    #[serde(default)]
    pub time: String,
    pub category: Category,
    pub severity: Severity,
    /// One clear line: what happened.
    pub headline: String,
    /// More detail (may be empty).
    #[serde(default)]
    pub detail: String,
    /// Full path of the file / program behind it.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
    /// The user account involved (accounts alerts), e.g. "support$  (Administrators)".
    #[serde(default, skip_serializing_if = "Option::is_none")] // old log records stay byte-identical
    pub account: Option<String>,
    /// Where the owner can look at it himself (the pop-up's OPEN button):
    /// "accounts" | "rdp" | "tasks" | "services" | "reg:HKLM\..." . Only opens a Windows viewer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect: Option<String>,
    /// The whole story behind it, written down when it happened: (name, text). See report.rs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")] // old log records stay byte-identical
    pub evidence: Vec<(String, String)>,
}

impl Alert {
    pub fn new(category: Category, severity: Severity, headline: impl Into<String>) -> Self {
        Alert {
            seq: 0,
            time: String::new(),
            category,
            severity,
            headline: clip(headline.into(), 300),
            detail: String::new(),
            path: None,
            pid: None,
            process: None,
            sha256: None,
            signer: None,
            account: None,
            inspect: None,
            evidence: vec![],
        }
    }
    pub fn account(mut self, a: impl Into<String>) -> Self {
        self.account = Some(clip(a.into(), 260));
        self
    }
    pub fn inspect(mut self, i: impl Into<String>) -> Self {
        self.inspect = Some(clip(i.into(), 600));
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = clip(d.into(), 4000);
        self
    }
    pub fn path(mut self, p: impl Into<String>) -> Self {
        self.path = Some(clip(p.into(), 1024));
        self
    }
    pub fn pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }
    pub fn process(mut self, p: impl Into<String>) -> Self {
        self.process = Some(clip(p.into(), 260));
        self
    }
}

/// Cut over-long text (an attacker could put megabytes in a file name or command line).
pub fn clip(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}
