//! Read-only registry access + command-line / path helpers for the detectors.
//! Keys are opened with KEY_READ only: ANGEL never writes what it watches.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::*;

pub use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE as HKLM, HKEY_USERS as HKU};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Str(String),
    Num(u32),
    Multi(Vec<String>),
    Other(usize),
}

impl Val {
    pub fn text(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::Num(n) => n.to_string(),
            Val::Multi(v) => v.join(" "),
            Val::Other(n) => format!("<{n} bytes>"),
        }
    }
    pub fn num(&self) -> Option<u32> {
        match self {
            Val::Num(n) => Some(*n),
            Val::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

pub fn open(root: HKEY, path: &str) -> Option<Key> {
    let w = wide(path);
    let mut h = HKEY::default();
    let r = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), Some(0), KEY_READ | KEY_WOW64_64KEY, &mut h) };
    (r == ERROR_SUCCESS).then_some(Key(h))
}

fn decode(ty: REG_VALUE_TYPE, data: &[u8]) -> Val {
    let words = || data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<u16>>();
    match ty {
        REG_SZ | REG_EXPAND_SZ => Val::Str(from_wide(&words())),
        REG_DWORD if data.len() >= 4 => Val::Num(u32::from_le_bytes([data[0], data[1], data[2], data[3]])),
        REG_MULTI_SZ => Val::Multi(String::from_utf16_lossy(&words()).split('\0').filter(|s| !s.is_empty()).map(String::from).collect()),
        _ => Val::Other(data.len()),
    }
}

impl Key {
    pub fn sub(&self, path: &str) -> Option<Key> {
        open(self.0, path)
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = vec![];
        let mut buf = vec![0u16; 512];
        for i in 0.. {
            let mut n = buf.len() as u32;
            let r = unsafe { RegEnumKeyExW(self.0, i, Some(PWSTR(buf.as_mut_ptr())), &mut n, None, None, None, None) };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..n as usize]));
        }
        out
    }

    pub fn values(&self) -> Vec<(String, Val)> {
        let mut out = vec![];
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u8; 8192];
        let mut i = 0u32;
        loop {
            let mut nn = name.len() as u32;
            let mut dn = data.len() as u32;
            let mut ty = 0u32;
            let r = unsafe { RegEnumValueW(self.0, i, Some(PWSTR(name.as_mut_ptr())), &mut nn, None, Some(&mut ty), Some(data.as_mut_ptr()), Some(&mut dn)) };
            if r.0 == 234 {
                // ERROR_MORE_DATA: grow and retry the same index
                if data.len() >= 1 << 20 {
                    i += 1; // a huge value: not a command line, skip it
                } else {
                    data.resize((dn as usize).max(data.len() * 2).min(1 << 20), 0);
                }
                continue;
            }
            if r != ERROR_SUCCESS {
                break;
            }
            out.push((String::from_utf16_lossy(&name[..nn as usize]), decode(REG_VALUE_TYPE(ty), &data[..dn as usize])));
            i += 1;
        }
        out
    }

    pub fn get(&self, value: &str) -> Option<Val> {
        let w = wide(value);
        let mut ty = REG_VALUE_TYPE(0);
        let mut n = 0u32;
        unsafe {
            if RegQueryValueExW(self.0, PCWSTR(w.as_ptr()), None, Some(&mut ty), None, Some(&mut n)) != ERROR_SUCCESS {
                return None;
            }
            let mut data = vec![0u8; n as usize + 2];
            n = data.len() as u32;
            if RegQueryValueExW(self.0, PCWSTR(w.as_ptr()), None, Some(&mut ty), Some(data.as_mut_ptr()), Some(&mut n)) != ERROR_SUCCESS {
                return None;
            }
            Some(decode(ty, &data[..n as usize]))
        }
    }

    pub fn has(&self, value: &str) -> bool {
        self.get(value).is_some()
    }
}

pub fn get(root: HKEY, path: &str, value: &str) -> Option<Val> {
    open(root, path)?.get(value)
}

/// Signed-in users' hives under HKEY_USERS: (SID, profile folder).
pub fn user_hives() -> Vec<(String, String)> {
    let Some(u) = open(HKU, "") else { return vec![] };
    u.subkeys()
        .into_iter()
        .filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes"))
        .map(|sid| {
            let prof = get(HKLM, &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"), "ProfileImagePath").map(|v| v.text()).unwrap_or_default();
            (sid, expand(&prof, None))
        })
        .collect()
}

/// All user profile folders on the PC (signed in or not).
pub fn profiles() -> Vec<String> {
    let Some(k) = open(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") else { return vec![] };
    k.subkeys()
        .into_iter()
        .filter(|s| s.starts_with("S-1-5-21-"))
        .filter_map(|s| k.sub(&s)?.get("ProfileImagePath").map(|v| expand(&v.text(), None)))
        .collect()
}

/// Expand %VARS%. With a user profile, the per-user ones point into that profile (ANGEL runs as SYSTEM).
pub fn expand(s: &str, profile: Option<&str>) -> String {
    let mut t = s.to_string();
    if let Some(p) = profile.filter(|p| !p.is_empty()) {
        for (var, sub) in [("%userprofile%", ""), ("%appdata%", r"\AppData\Roaming"), ("%localappdata%", r"\AppData\Local"), ("%temp%", r"\AppData\Local\Temp"), ("%tmp%", r"\AppData\Local\Temp")] {
            while let Some(i) = t.to_ascii_lowercase().find(var) {
                t.replace_range(i..i + var.len(), &format!("{p}{sub}"));
            }
        }
    }
    if !t.contains('%') {
        return t;
    }
    let w = wide(&t);
    let mut buf = vec![0u16; 4096];
    let n = unsafe { windows::Win32::System::Environment::ExpandEnvironmentStringsW(PCWSTR(w.as_ptr()), Some(&mut buf)) };
    if n == 0 || n as usize > buf.len() {
        return t;
    }
    from_wide(&buf)
}

/// Driver / service paths to normal Windows paths (\SystemRoot\..., system32\..., \??\C:\...).
pub fn normal_path(p: &str) -> String {
    let t = p.trim().trim_matches('"');
    let l = t.to_ascii_lowercase();
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    if let Some(r) = l.strip_prefix(r"\systemroot\") {
        return format!(r"{win}\{}", &t[t.len() - r.len()..]);
    }
    if l.starts_with(r"system32\") || l.starts_with(r"syswow64\") {
        return format!(r"{win}\{t}");
    }
    if let Some(r) = t.strip_prefix(r"\??\") {
        return r.to_string();
    }
    t.to_string()
}

/// Command line of a running process (None = gone / protected). Works with limited query rights.
pub fn command_line(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(h: windows::Win32::Foundation::HANDLE, class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> i32;
    }
    #[repr(C)]
    struct UStr {
        len: u16,
        max: u16,
        buf: *const u16,
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut need = 0u32;
        let _ = NtQueryInformationProcess(h, 60, std::ptr::null_mut(), 0, &mut need);
        let mut out = None;
        if need > 0 && need < 1 << 20 {
            let mut b = vec![0u64; (need as usize + 7) / 8];
            if NtQueryInformationProcess(h, 60, b.as_mut_ptr() as *mut u8, need, &mut need) >= 0 {
                let u = &*(b.as_ptr() as *const UStr);
                if !u.buf.is_null() {
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(u.buf, u.len as usize / 2)));
                }
            }
        }
        let _ = CloseHandle(h);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_registry() {
        let v = get(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName").expect("ProductName");
        assert!(v.text().contains("Windows"));
        let k = open(HKLM, r"SYSTEM\CurrentControlSet\Services").unwrap();
        assert!(k.subkeys().len() > 100);
        assert!(!profiles().is_empty());
    }

    #[test]
    fn paths_and_command_lines() {
        assert_eq!(normal_path(r"\SystemRoot\System32\drivers\x.sys").to_ascii_lowercase(), r"c:\windows\system32\drivers\x.sys");
        assert_eq!(normal_path(r"System32\drivers\x.sys").to_ascii_lowercase(), r"c:\windows\system32\drivers\x.sys");
        assert_eq!(normal_path(r"\??\C:\a\b.sys"), r"C:\a\b.sys");
        assert_eq!(expand(r"%APPDATA%\x.exe", Some(r"C:\Users\bob")), r"C:\Users\bob\AppData\Roaming\x.exe");
        assert!(expand(r"%windir%\a", None).to_ascii_lowercase().ends_with(r"windows\a"));
        let me = command_line(std::process::id()).expect("own command line");
        assert!(me.to_ascii_lowercase().contains(".exe"), "{me}");
    }
}
