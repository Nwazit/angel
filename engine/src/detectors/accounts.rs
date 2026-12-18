//! ACCOUNTS + RDP: someone made a way back in.
//!  - new local user (Critical when hidden, ending in '$' or straight into Administrators)
//!  - user added to Administrators / Remote Desktop Users
//!  - Guest / built-in Administrator switched on
//!  - user hidden from the sign-in screen (Winlogon SpecialAccounts\UserList)
//!  - Remote Desktop switched on, its safety check (NLA) switched off, its port moved
//!  - remote admin over the network unlocked (LocalAccountTokenFilterPolicy), blank passwords allowed remotely
//! First run = baseline (only hidden accounts are reported). Nothing is ever changed.

use crate::detectors::reg::{self, HKLM};
use crate::modules::{Ctx, Seen};
use angel_core::alert::{Alert, Category, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::NetManagement::*;
use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    /// user -> (RID, enabled)
    pub users: BTreeMap<String, (u32, bool)>,
    pub admins: BTreeSet<String>,
    pub rdp_users: BTreeSet<String>,
    pub hidden: BTreeSet<String>,
    pub rdp_on: bool,
    pub nla: bool,
    pub rdp_port: u32,
    pub token_filter_off: bool,
    pub blank_pw_remote: bool,
}

fn pw(p: PWSTR) -> String {
    if p.is_null() {
        String::new()
    } else {
        unsafe { p.to_string().unwrap_or_default() }
    }
}

fn users() -> BTreeMap<String, (u32, bool)> {
    let mut out = BTreeMap::new();
    unsafe {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let r = NetUserEnum(PCWSTR::null(), 20, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None);
        if (r == 0 || r == 234) && !buf.is_null() {
            for u in std::slice::from_raw_parts(buf as *const USER_INFO_20, read as usize) {
                out.insert(pw(u.usri20_name), (u.usri20_user_id, u.usri20_flags.0 & UF_ACCOUNTDISABLE.0 == 0));
            }
        }
        if !buf.is_null() {
            NetApiBufferFree(Some(buf as *const _));
        }
    }
    out
}

/// Local name of a well-known group (the name changes with the Windows language).
fn group_name(sid: &str) -> Option<String> {
    unsafe {
        let w: Vec<u16> = sid.encode_utf16().chain(Some(0)).collect();
        let mut p = PSID::default();
        ConvertStringSidToSidW(PCWSTR(w.as_ptr()), &mut p).ok()?;
        let mut name = vec![0u16; 256];
        let mut dom = vec![0u16; 256];
        let (mut nn, mut dn) = (256u32, 256u32);
        let mut use_ = SID_NAME_USE::default();
        let r = LookupAccountSidW(PCWSTR::null(), p, Some(PWSTR(name.as_mut_ptr())), &mut nn, Some(PWSTR(dom.as_mut_ptr())), &mut dn, &mut use_);
        let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(p.0)));
        r.ok()?;
        Some(String::from_utf16_lossy(&name[..nn as usize]))
    }
}

/// Members of a local group, as "DOMAIN\name".
fn members(sid: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(g) = group_name(sid) else { return out };
    let gw: Vec<u16> = g.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let r = NetLocalGroupGetMembers(PCWSTR::null(), PCWSTR(gw.as_ptr()), 3, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None);
        if r == 0 && !buf.is_null() {
            for m in std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_3, read as usize) {
                out.insert(pw(m.lgrmi3_domainandname));
            }
        }
        if !buf.is_null() {
            NetApiBufferFree(Some(buf as *const _));
        }
    }
    out
}

pub fn snapshot() -> State {
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    let rdp = format!(r"{ts}\WinStations\RDP-Tcp");
    let num = |p: &str, v: &str| reg::get(HKLM, p, v).and_then(|x| x.num());
    let hidden = reg::open(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList")
        .map(|k| k.values().into_iter().filter(|(_, v)| v.num() == Some(0)).map(|(n, _)| n).collect())
        .unwrap_or_default();
    State {
        users: users(),
        admins: members("S-1-5-32-544"),
        rdp_users: members("S-1-5-32-555"),
        hidden,
        rdp_on: num(ts, "fDenyTSConnections") == Some(0),
        nla: num(&rdp, "UserAuthentication").unwrap_or(1) != 0,
        rdp_port: num(&rdp, "PortNumber").unwrap_or(3389),
        token_filter_off: num(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "LocalAccountTokenFilterPolicy") == Some(1),
        blank_pw_remote: num(r"SYSTEM\CurrentControlSet\Control\Lsa", "LimitBlankPasswordUse") == Some(0),
    }
}

fn short(member: &str) -> &str {
    member.rsplit('\\').next().unwrap_or(member)
}

fn a(sev: Severity, head: String, detail: String) -> Alert {
    Alert::new(Category::HiddenAccount, sev, head).detail(format!("{detail} ANGEL did not change it."))
}

/// "support$  (Administrators, hidden)": the account and what it can do, for the pop-up's ACCOUNT row.
pub fn who(s: &State, u: &str) -> String {
    let mut tags = vec![];
    if s.admins.iter().any(|m| short(m).eq_ignore_ascii_case(u)) {
        tags.push("Administrators");
    }
    if s.rdp_users.iter().any(|m| short(m).eq_ignore_ascii_case(u)) {
        tags.push("Remote Desktop Users");
    }
    if s.hidden.contains(u) {
        tags.push("hidden");
    }
    match s.users.get(u) {
        Some((_, false)) => tags.push("disabled"),
        None => tags.push("not a local user"),
        _ => {}
    }
    if tags.is_empty() {
        u.to_string()
    } else {
        format!("{u}  ({})", tags.join(", "))
    }
}

const USERLIST: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";

/// What changed between two states, as alerts.
pub fn diff(old: &State, new: &State) -> Vec<Alert> {
    let mut v = diff_raw(old, new);
    // every alert gets the account (if one) and where to look at it
    for al in v.iter_mut() {
        if al.inspect.is_none() {
            al.inspect = Some("accounts".into());
        }
    }
    v
}

fn diff_raw(old: &State, new: &State) -> Vec<Alert> {
    let mut v = vec![];
    let is_admin = |s: &State, u: &str| s.admins.iter().any(|m| short(m).eq_ignore_ascii_case(u));
    for (u, (rid, on)) in &new.users {
        match old.users.get(u) {
            None => {
                let hidden = new.hidden.contains(u);
                let dollar = u.ends_with('$');
                let admin = is_admin(new, u);
                let sev = if hidden || dollar || admin { Severity::Critical } else { Severity::High };
                let mut why = vec![];
                if dollar {
                    why.push("its name ends in '$', a trick to hide it from user lists");
                }
                if hidden {
                    why.push("it is hidden from the sign-in screen");
                }
                if admin {
                    why.push("it is an ADMINISTRATOR");
                }
                let extra = if why.is_empty() { String::new() } else { format!(" Warning: {}.", why.join("; ")) };
                v.push(a(sev, format!("New user account created: {u}"), format!("A new local account '{u}' appeared.{extra} Attackers create accounts to get back in later.")).account(who(new, u)));
            }
            Some((_, was_on)) if !was_on && *on => {
                let sev = if *rid == 500 || *rid == 501 { Severity::High } else { Severity::Medium };
                let what = match rid {
                    501 => " (the GUEST account: anyone can sign in with it)",
                    500 => " (the built-in Administrator)",
                    _ => "",
                };
                v.push(a(sev, format!("Account switched on: {u}"), format!("The disabled account '{u}'{what} was enabled.")).account(who(new, u)));
            }
            _ => {}
        }
    }
    for m in new.admins.difference(&old.admins) {
        let u = short(m);
        if !old.users.contains_key(u) && new.users.contains_key(u) {
            continue; // already reported as a new admin user
        }
        v.push(a(Severity::Critical, format!("{u} was made an ADMINISTRATOR"), format!("'{m}' was added to the Administrators group: full control of this PC.")).account(who(new, u)));
    }
    for m in new.rdp_users.difference(&old.rdp_users) {
        v.push(a(Severity::High, format!("{} may now sign in over Remote Desktop", short(m)), format!("'{m}' was added to the Remote Desktop Users group.")).account(who(new, short(m))));
    }
    for u in new.hidden.difference(&old.hidden) {
        if !old.users.contains_key(u) && new.users.contains_key(u) {
            continue;
        }
        v.push(a(Severity::Critical, format!("Account hidden from the sign-in screen: {u}"), format!("'{u}' was added to Winlogon\\SpecialAccounts\\UserList with 0: it no longer shows on the sign-in screen, a backdoor-account trick.")).account(who(new, u)).inspect(format!("reg:{USERLIST}")));
    }
    if new.rdp_on && !old.rdp_on {
        let sev = if !new.nla { Severity::Critical } else { Severity::High };
        v.push(a(sev, "Remote Desktop was switched ON".into(), format!("This PC now accepts Remote Desktop connections (port {}).{}", new.rdp_port, if new.nla { "" } else { " Network Level Authentication is OFF too." })).inspect("rdp"));
    }
    if old.nla && !new.nla {
        v.push(a(Severity::High, "Remote Desktop safety check (NLA) was switched OFF".into(), "Network Level Authentication was turned off: the sign-in screen is shown to anyone before they prove who they are.".into()).inspect("rdp"));
    }
    if new.rdp_port != old.rdp_port {
        v.push(a(Severity::High, format!("Remote Desktop port moved to {}", new.rdp_port), format!("The Remote Desktop port changed from {} to {}: attackers move it to hide from scans.", old.rdp_port, new.rdp_port)).inspect(r"reg:HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"));
    }
    if new.token_filter_off && !old.token_filter_off {
        v.push(a(Severity::High, "Remote admin access over the network was unlocked".into(), "LocalAccountTokenFilterPolicy = 1: local admin accounts now get full rights over the network (used for lateral movement / PsExec).".into()).inspect(r"reg:HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"));
    }
    if new.blank_pw_remote && !old.blank_pw_remote {
        v.push(a(Severity::High, "Accounts with NO password can now sign in remotely".into(), "LimitBlankPasswordUse = 0: accounts with an empty password can be used over the network.".into()).inspect(r"reg:HKLM\SYSTEM\CurrentControlSet\Control\Lsa"));
    }
    v
}

pub fn run(ctx: &Ctx) {
    let file = ctx.data_dir().map(|d| d.join("accounts.json"));
    let saved: Option<State> = file.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok());
    let mut seen = Seen::load(ctx, "accounts");
    let mut old = saved.unwrap_or_else(|| {
        let s = snapshot();
        // first run: report only what is hidden right now
        for u in &s.hidden {
            if s.users.contains_key(u) && seen.first(&format!("hidden|{u}")) {
                ctx.report(a(Severity::High, format!("Account hidden from the sign-in screen: {u}"), format!("'{u}' exists but is hidden by Winlogon\\SpecialAccounts\\UserList. Some apps do this for service accounts; if you do not know it, someone may have a backdoor account.")).account(who(&s, u)).inspect(format!("reg:{USERLIST}")));
            }
        }
        s
    });
    let save = |s: &State| {
        if let (Some(p), Ok(b)) = (&file, serde_json::to_vec(s)) {
            let _ = angel_core::write_atomic(p, &b);
        }
    };
    save(&old);
    loop {
        if !ctx.wait(Duration::from_secs(10)) {
            return;
        }
        let new = snapshot();
        if new.users.is_empty() {
            continue; // a failed read must never look like "all users deleted"
        }
        if new != old {
            for al in diff(&old, &new) {
                ctx.report(al);
            }
            save(&new);
            old = new;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_pc_is_read() {
        let s = snapshot();
        assert!(!s.users.is_empty());
        assert!(!s.admins.is_empty(), "{s:?}");
        eprintln!("{s:#?}");
    }

    #[test]
    fn changes_are_judged() {
        let mut old = State { nla: true, rdp_port: 3389, ..Default::default() };
        old.users.insert("me".into(), (1001, true));
        old.users.insert("Guest".into(), (501, false));
        old.admins.insert(r"PC\me".into());
        assert!(diff(&old, &old).is_empty());
        let mut new = old.clone();
        new.users.insert("support$".into(), (1002, true));
        new.admins.insert(r"PC\support$".into());
        new.users.insert("Guest".into(), (501, true));
        new.rdp_on = true;
        new.nla = false;
        let al = diff(&old, &new);
        let heads: Vec<&str> = al.iter().map(|a| a.headline.as_str()).collect();
        assert!(al.iter().any(|a| a.headline.contains("support$") && a.severity == Severity::Critical), "{heads:?}");
        assert!(!heads.iter().any(|h| h.contains("made an ADMINISTRATOR")), "new admin user reported once: {heads:?}");
        assert!(heads.iter().any(|h| h.contains("Guest")));
        assert!(al.iter().any(|a| a.headline.contains("Remote Desktop was switched ON") && a.severity == Severity::Critical));
        assert!(heads.iter().any(|h| h.contains("NLA")));
        let mut hid = old.clone();
        hid.hidden.insert("me".into());
        hid.admins.insert(r"PC\other".into());
        let al = diff(&old, &hid);
        assert_eq!(al.len(), 2);
        assert!(al.iter().all(|a| a.severity == Severity::Critical));
    }
}
