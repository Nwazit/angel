//! Windows look-ups shared by the detectors: who is this process, is the file signed and by whom,
//! its SHA-256 and age. All read-only: ANGEL never touches what it looks at.

use std::path::Path;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Full path of the program a process runs (None = gone or protected).
pub fn process_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut n = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(String::from_utf16_lossy(&buf[..n as usize]))
    }
}

pub fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// Digital signature of a file (embedded Authenticode).
#[derive(Clone, Debug, PartialEq)]
pub enum Sig {
    /// Valid, trusted signature: the signer's name.
    Valid(String),
    /// Signed, but the signature is broken / untrusted / revoked.
    Bad(String),
    /// No embedded signature. (Windows' own files are often signed in a catalog instead.)
    None,
}

impl Sig {
    pub fn text(&self, path: &str) -> String {
        match self {
            Sig::Valid(n) => n.clone(),
            Sig::Bad(n) => format!("BROKEN SIGNATURE ({n})"),
            Sig::None if path.to_ascii_lowercase().starts_with("c:\\windows\\") => "Windows file (catalog-signed)".into(),
            Sig::None => "NOT SIGNED".into(),
        }
    }
    pub fn trusted(&self, path: &str) -> bool {
        matches!(self, Sig::Valid(_)) || (matches!(self, Sig::None) && path.to_ascii_lowercase().starts_with("c:\\windows\\"))
    }
}

pub fn signature(path: &str) -> Sig {
    match embedded_signature(path) {
        // no signature inside the file: Windows / Microsoft files are often signed in a catalog
        Sig::None => catalog_signature(path).unwrap_or(Sig::None),
        s => s,
    }
}

/// `signature`, remembered for 10 minutes per file (path + size + date): checks that repeat stay cheap.
pub fn signature_cached(path: &str) -> Sig {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant, SystemTime};
    type Key = (String, u64, Option<SystemTime>);
    static CACHE: Mutex<Option<HashMap<Key, (Instant, Sig)>>> = Mutex::new(None);
    let m = std::fs::metadata(path).ok();
    let key: Key = (path.to_ascii_lowercase(), m.as_ref().map(|m| m.len()).unwrap_or(0), m.and_then(|m| m.modified().ok()));
    {
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, s)) = g.get_or_insert_with(HashMap::new).get(&key) {
            if t.elapsed() < Duration::from_secs(600) {
                return s.clone();
            }
        }
    }
    let s = signature(path); // slow part, outside the lock
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let c = g.get_or_insert_with(HashMap::new);
    if c.len() > 5000 {
        c.clear();
    }
    c.insert(key, (Instant::now(), s.clone()));
    s
}

/// The name a program gives itself ("Claude", "Google Chrome"). Only a label: check the signature first.
pub fn product_name(path: &str) -> Option<String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    let p: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let n = GetFileVersionInfoSizeW(PCWSTR(p.as_ptr()), None);
        if n == 0 {
            return None;
        }
        let mut b = vec![0u8; n as usize];
        GetFileVersionInfoW(PCWSTR(p.as_ptr()), None, n, b.as_mut_ptr() as _).ok()?;
        let (mut v, mut len) = (std::ptr::null_mut(), 0u32);
        if !VerQueryValueW(b.as_ptr() as _, w!("\\VarFileInfo\\Translation"), &mut v, &mut len).as_bool() || len < 4 {
            return None;
        }
        let lang = std::ptr::read_unaligned(v as *const [u16; 2]);
        for key in ["FileDescription", "ProductName"] {
            let q: Vec<u16> = format!("\\StringFileInfo\\{:04x}{:04x}\\{key}", lang[0], lang[1]).encode_utf16().chain(Some(0)).collect();
            if VerQueryValueW(b.as_ptr() as _, PCWSTR(q.as_ptr()), &mut v, &mut len).as_bool() && len > 1 {
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(v as *const u16, len as usize));
                let s: String = s.split('\0').next().unwrap_or("").trim().chars().take(40).collect();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    }
}

/// When a process started (Windows file time). Tells a real parent from a reused process ID.
pub fn process_started(pid: u32) -> Option<u64> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetProcessTimes;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let r = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
        let _ = CloseHandle(h);
        r.ok()?;
        Some((c.dwHighDateTime as u64) << 32 | c.dwLowDateTime as u64)
    }
}

fn trust_data() -> windows::Win32::Security::WinTrust::WINTRUST_DATA {
    use windows::Win32::Security::WinTrust::*;
    WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    }
}

/// Signature from a Windows security catalog (how Microsoft signs most of its own files).
fn catalog_signature(path: &str) -> Option<Sig> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::Cryptography::Catalog::*;
    use windows::Win32::Security::WinTrust::*;
    let f = std::fs::File::open(path).ok()?;
    let h = HANDLE(f.as_raw_handle() as _);
    unsafe {
        let mut admin = 0isize;
        CryptCATAdminAcquireContext2(&mut admin, None, windows::core::w!("SHA256"), None, None).ok()?;
        let mut hash = vec![0u8; 100];
        let mut n = hash.len() as u32;
        let out = (|| {
            CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut n, Some(hash.as_mut_ptr()), None).ok()?;
            let ci = CryptCATAdminEnumCatalogFromHash(admin, &hash[..n as usize], None, None);
            if ci == 0 {
                return None;
            }
            let mut info = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
            let ok = CryptCATCatalogInfoFromContext(ci, &mut info, 0).is_ok();
            let r = ok.then(|| {
                let tag = wide(&hex::encode_upper(&hash[..n as usize]));
                let wpath = wide(path);
                let mut cat = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(tag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                    hMemberFile: h,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: n,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                let mut data = trust_data();
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.Anonymous.pCatalog = &mut cat;
                let (r, name) = verify(&mut data);
                (r == 0).then(|| Sig::Valid(format!("{} (catalog)", if name.is_empty() { "Microsoft Windows".into() } else { name })))
            });
            let _ = CryptCATAdminReleaseCatalogContext(admin, ci, 0);
            r.flatten()
        })();
        let _ = CryptCATAdminReleaseContext(admin, 0);
        out
    }
}

/// Run WinVerifyTrust on prepared data: (result, signer name).
unsafe fn verify(data: &mut windows::Win32::Security::WinTrust::WINTRUST_DATA) -> (i32, String) {
    use windows::core::GUID;
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows::Win32::Security::WinTrust::*;
    unsafe {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let r = WinVerifyTrust(HWND(-1isize as _), &mut action, data as *mut _ as *mut _);
        let mut name = String::new();
        let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !prov.is_null() {
            let sg = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if !sg.is_null() && !(*sg).pasCertChain.is_null() && (*sg).csCertChain > 0 {
                let cert = (*(*sg).pasCertChain).pCert;
                if !cert.is_null() {
                    let mut buf = vec![0u16; 256];
                    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
                    if n > 1 {
                        name = String::from_utf16_lossy(&buf[..n as usize - 1]);
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(HWND(-1isize as _), &mut action, data as *mut _ as *mut _);
        (r, name)
    }
}

fn embedded_signature(path: &str) -> Sig {
    use windows::core::GUID;
    use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows::Win32::Security::WinTrust::*;
    let wpath = wide(path);
    unsafe {
        let mut file = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(wpath.as_ptr()), ..Default::default() };
        let mut data = trust_data();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let r = WinVerifyTrust(HWND(-1isize as _), &mut action, &mut data as *mut _ as *mut _);
        // signer name (also present when the signature does not verify)
        let mut name = String::new();
        let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
        if !prov.is_null() {
            let sg = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if !sg.is_null() && !(*sg).pasCertChain.is_null() && (*sg).csCertChain > 0 {
                let cert = (*(*sg).pasCertChain).pCert;
                if !cert.is_null() {
                    let mut buf = vec![0u16; 256];
                    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
                    if n > 1 {
                        name = String::from_utf16_lossy(&buf[..n as usize - 1]);
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(HWND(-1isize as _), &mut action, &mut data as *mut _ as *mut _);
        const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
        const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
        const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;
        match r {
            0 => Sig::Valid(if name.is_empty() { "signed".into() } else { name }),
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Sig::None,
            _ if name.is_empty() => Sig::None,
            _ => Sig::Bad(name),
        }
    }
}

/// SHA-256 of a file (files over 256 MB are skipped: too slow for a light agent).
pub fn sha256_file(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > 256 * 1024 * 1024 {
        return None;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

/// "created 3 minutes ago" style age of a file.
pub fn file_age(path: &str) -> Option<String> {
    let created = std::fs::metadata(Path::new(path)).ok()?.created().ok()?;
    let s = created.elapsed().ok()?.as_secs();
    Some(match s {
        0..=119 => format!("{s} seconds ago"),
        120..=7199 => format!("{} minutes ago", s / 60),
        7200..=172_799 => format!("{} hours ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    })
}

/// Everything ANGEL shows about a program: path, signer text, trusted?, sha256, age.
pub struct ProgramInfo {
    pub path: String,
    pub name: String,
    pub signer: String,
    pub trusted: bool,
    pub sha256: Option<String>,
    pub age: Option<String>,
}

pub fn program_info(path: &str) -> ProgramInfo {
    let sig = signature(path);
    ProgramInfo { path: path.to_string(), name: file_name(path), signer: sig.text(path), trusted: sig.trusted(path), sha256: sha256_file(path), age: file_age(path) }
}

impl crate::alert::Alert {
    /// Fill path / process / pid / signer / sha256 from a program.
    pub fn program(mut self, info: &ProgramInfo, pid: u32) -> Self {
        self = self.path(info.path.clone()).process(info.name.clone()).pid(pid);
        self.signer = Some(info.signer.clone());
        self.sha256 = info.sha256.clone();
        self
    }
}

#[allow(dead_code)]
fn _unused(_: HANDLE) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_programs_are_recognised() {
        let me = process_path(std::process::id()).expect("own path");
        assert!(me.to_ascii_lowercase().ends_with(".exe"));
        let np = r"C:\Windows\System32\notepad.exe";
        if Path::new(np).exists() {
            let s = signature(np);
            assert!(s.trusted(np), "{s:?}");
            assert_eq!(sha256_file(np).map(|h| h.len()), Some(64));
        }
        // cmd.exe has no signature inside: Microsoft signs it in a catalog
        let cmd = r"C:\Windows\System32\cmd.exe";
        assert!(matches!(signature(cmd), Sig::Valid(ref n) if n.contains("catalog")), "{:?}", signature(cmd));
        // a test exe built here is not signed
        assert_eq!(signature(&me), Sig::None);
        assert_eq!(signature(&me).text(&me), "NOT SIGNED");
        assert!(process_path(0x7FFF_FFF0).is_none());
    }
}
