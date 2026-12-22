//! BROWSER EXTENSIONS: a new add-on appeared in Chrome, Edge, Brave, Vivaldi, Opera or Firefox,
//! or a browser policy now FORCES an add-on in (a favourite trick of stealers and ad-injectors).
//! First run = baseline (nothing reported). Nothing is ever changed or removed.

use crate::detectors::reg::{self, HKLM, HKU};
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// (browser, folder under the profile that holds "User Data")
const CHROMIUM: &[(&str, &str)] = &[
    ("Chrome", r"AppData\Local\Google\Chrome\User Data"),
    ("Edge", r"AppData\Local\Microsoft\Edge\User Data"),
    ("Brave", r"AppData\Local\BraveSoftware\Brave-Browser\User Data"),
    ("Vivaldi", r"AppData\Local\Vivaldi\User Data"),
    ("Opera", r"AppData\Roaming\Opera Software\Opera Stable"),
    ("Opera GX", r"AppData\Roaming\Opera Software\Opera GX Stable"),
];

/// Permissions that let an add-on read or change everything you do in the browser.
pub const STRONG: &[&str] = &["nativeMessaging", "debugger", "proxy", "cookies", "webRequestBlocking", "clipboardRead", "management", "declarativeNetRequestWithHostAccess", "scripting"];

#[derive(Clone)]
pub struct Ext {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub dir: PathBuf,
    pub perms: Vec<String>,
    pub all_sites: bool,
}

fn read_json(p: &Path) -> Option<serde_json::Value> {
    let b = std::fs::read(p).ok()?;
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&b);
    serde_json::from_slice(b).ok()
}

/// "__MSG_appName__" -> the English text from _locales.
fn real_name(dir: &Path, name: &str) -> String {
    if let Some(k) = name.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) {
        for loc in ["en", "en_US", "en_GB"] {
            if let Some(v) = read_json(&dir.join("_locales").join(loc).join("messages.json")) {
                if let Some(m) = v.as_object().and_then(|o| o.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k))).and_then(|(_, m)| m["message"].as_str()) {
                    return m.to_string();
                }
            }
        }
    }
    name.to_string()
}

fn chromium_ext(browser: &str, id: &str, idir: &Path) -> Option<Ext> {
    // newest version folder
    let ver = std::fs::read_dir(idir).ok()?.flatten().filter(|e| e.path().is_dir()).max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())?.path();
    let m = read_json(&ver.join("manifest.json"))?;
    let mut perms: Vec<String> = vec![];
    let mut all_sites = false;
    for key in ["permissions", "host_permissions", "optional_permissions"] {
        for p in m[key].as_array().into_iter().flatten().filter_map(|p| p.as_str()) {
            if p == "<all_urls>" || p.starts_with("*://*/") || p.starts_with("http://*/") || p.starts_with("https://*/") {
                all_sites = true;
            } else if key != "optional_permissions" {
                perms.push(p.to_string());
            }
        }
    }
    for cs in m["content_scripts"].as_array().into_iter().flatten() {
        if cs["matches"].as_array().into_iter().flatten().filter_map(|p| p.as_str()).any(|p| p == "<all_urls>" || p.starts_with("*://*/")) {
            all_sites = true;
        }
    }
    let name = real_name(&ver, m["name"].as_str().unwrap_or(id));
    Some(Ext { browser: browser.into(), id: id.into(), name, dir: ver, perms, all_sites })
}

/// Every installed add-on of every user: key "browser|profile|id".
pub fn collect() -> BTreeMap<String, Ext> {
    let mut out = BTreeMap::new();
    for prof in reg::profiles() {
        let user = Path::new(&prof).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        for (browser, ud) in CHROMIUM {
            let ud = Path::new(&prof).join(ud);
            let Ok(rd) = std::fs::read_dir(&ud) else { continue };
            // Default, Profile 1, ... (Opera keeps Extensions right in its folder)
            let mut profiles: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.join("Extensions").is_dir()).collect();
            if ud.join("Extensions").is_dir() {
                profiles.push(ud.clone());
            }
            for bp in profiles {
                let pname = bp.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                for e in std::fs::read_dir(bp.join("Extensions")).into_iter().flatten().flatten() {
                    let id = e.file_name().to_string_lossy().to_string();
                    if id.len() != 32 {
                        continue; // "Temp" and other non-extension folders
                    }
                    if let Some(x) = chromium_ext(&format!("{browser} ({user}, {pname})"), &id, &e.path()) {
                        out.insert(format!("{browser}|{user}|{pname}|{id}"), x);
                    }
                }
            }
        }
        // Firefox: one .xpi (or folder) per add-on
        let ff = Path::new(&prof).join(r"AppData\Roaming\Mozilla\Firefox\Profiles");
        for p in std::fs::read_dir(&ff).into_iter().flatten().flatten() {
            let pname = p.file_name().to_string_lossy().to_string();
            for e in std::fs::read_dir(p.path().join("extensions")).into_iter().flatten().flatten() {
                let id = e.file_name().to_string_lossy().trim_end_matches(".xpi").to_string();
                out.insert(
                    format!("Firefox|{user}|{pname}|{id}"),
                    Ext { browser: format!("Firefox ({user})"), id: id.clone(), name: id, dir: e.path(), perms: vec![], all_sites: false },
                );
            }
        }
    }
    out
}

/// Browser policies that force add-ons in: key "policy|<where>|<value>".
pub fn forced() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let policy_keys = [
        r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
        r"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist",
        r"SOFTWARE\WOW6432Node\Policies\Google\Chrome\ExtensionInstallForcelist",
    ];
    let mut look = |root, prefix: &str, path: &str| {
        if let Some(k) = reg::open(root, path) {
            for (_, v) in k.values() {
                out.insert(format!("policy|{prefix}{path}|{}", v.text()), format!("{prefix}{path}"));
            }
        }
    };
    for p in policy_keys {
        look(HKLM, r"HKLM\", p);
    }
    for (sid, _) in reg::user_hives() {
        for p in policy_keys {
            look(HKU, &format!(r"HKU\{sid}\"), &format!(r"{sid}\{p}"));
        }
    }
    out
}

pub fn judge(x: &Ext) -> Alert {
    let strong: Vec<&String> = x.perms.iter().filter(|p| STRONG.iter().any(|s| s.eq_ignore_ascii_case(p))).collect();
    let crit = x.all_sites && !strong.is_empty();
    let mut why = vec![];
    if x.all_sites {
        why.push("It can READ AND CHANGE every website you open (passwords you type, bank pages, crypto sites).".to_string());
    }
    if !strong.is_empty() {
        why.push(format!("Strong rights: {}.", strong.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    if why.is_empty() {
        why.push("It asks for no dangerous rights.".into());
    }
    Alert::new(Category::BrowserExtension, if crit { Severity::Critical } else if x.all_sites { Severity::High } else { Severity::Medium }, format!("New browser add-on: {}", x.name))
        .detail(format!("{} got a new add-on '{}' (id {}). {} If you did not add it, remove it in the browser's Extensions page.", x.browser, x.name, x.id, why.join(" ")))
        .path(x.dir.to_string_lossy().to_string())
}

pub fn run(ctx: &Ctx) {
    let first = !ctx.data_dir().map(|d| d.join("seen-extensions.json").exists()).unwrap_or(false);
    let mut seen = Seen::load(ctx, "extensions");
    // very first look = baseline: what is already installed is the owner's.
    // Later starts compare with that memory, so an add-on slipped in while ANGEL was off is still reported.
    if first {
        for k in collect().keys().chain(forced().keys()) {
            seen.first(k);
        }
        seen.first("baseline-done");
    }
    loop {
        if !ctx.wait(Duration::from_secs(20)) {
            return;
        }
        for (k, x) in collect() {
            if seen.first(&k) {
                ctx.report(judge(&x));
            }
        }
        for (k, place) in forced() {
            if seen.first(&k) {
                let val = k.rsplit('|').next().unwrap_or("").to_string();
                ctx.report(
                    Alert::new(Category::BrowserExtension, Severity::Critical, "A browser policy now FORCES an add-on in")
                        .detail(format!("'{val}' was put in {place}. The browser installs it and you cannot remove it from the browser. Malware uses this to keep a spy add-on in."))
                        .inspect(format!("reg:{place}")),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_this_pc() {
        let _ = collect();
        let _ = forced();
    }
}
