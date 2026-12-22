//! WALLET FILES and TOKEN THEFT: a stranger program goes after your crypto wallets, or your
//! Discord / Telegram / browser sessions and saved passwords. Two signs, both live:
//!  1. a program that is not the wallet / browser / app names those files on its command line
//!     (scripts and stealers that read or copy them);
//!  2. a COPY of such a file appears in a drop zone (Temp, Public, ProgramData, Desktop, Downloads,
//!     Documents): stealers copy the locked databases out before they upload them.
//! Nothing is ever blocked, moved or deleted.

use crate::detectors::{ownprofile, procs, reg};
use crate::modules::Ctx;
use angel_core::alert::{Alert, Category, Severity};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Re-alert EVERY time an attack recurs (not once-ever), but collapse the same event inside one
/// short burst so a single copy is not reported twice. Returns the running count when it should
/// alert (1 the first time, 2, 3, … on each later re-run), or None to stay quiet this burst.
fn again(hits: &mut HashMap<String, (u32, Instant)>, key: &str, window: Duration) -> Option<u32> {
    let now = Instant::now();
    if hits.len() > 20_000 {
        hits.clear();
    }
    match hits.get_mut(key) {
        Some((_, t)) if t.elapsed() < window => {
            *t = now;
            None
        }
        Some((n, t)) => {
            *n += 1;
            *t = now;
            Some(*n)
        }
        None => {
            hits.insert(key.to_string(), (1, now));
            Some(1)
        }
    }
}

/// " (again — 3rd time)" for a repeat, "" the first time.
fn repeat_tag(n: u32) -> String {
    if n <= 1 {
        return String::new();
    }
    let ord = match n % 100 {
        11..=13 => "th",
        _ => match n % 10 {
            2 => "nd",
            3 => "rd",
            _ => "th",
        },
    };
    format!(" (again — {n}{ord} time)")
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Wallet,
    Token,
}

struct Store {
    /// lower-case text that marks the store on a command line or in a path.
    /// Kept scrambled in the binary: in plain text a list of wallet / session file names
    /// looks exactly like an info-stealer's target list to an antivirus scanner.
    mark: String,
    /// what it is, for the alert
    what: &'static str,
}

fn st(mark: String, what: &'static str) -> Store {
    Store { mark, what }
}

fn wallets() -> Vec<Store> {
    vec![
        st(crate::hide!(b"wallet.dat"), "a Bitcoin-style wallet file"),
        st(crate::hide!(b"\\exodus\\exodus.wallet"), "the Exodus wallet"),
        st(crate::hide!(b"seed.seco"), "the Exodus wallet seed"),
        st(crate::hide!(b"\\electrum\\wallets"), "Electrum wallets"),
        st(crate::hide!(b"\\atomic\\local storage"), "the Atomic wallet"),
        st(crate::hide!(b"\\ethereum\\keystore"), "Ethereum keystore files"),
        st(crate::hide!(b"\\coinomi\\"), "the Coinomi wallet"),
        st(crate::hide!(b"\\guarda\\"), "the Guarda wallet"),
        st(crate::hide!(b"\\monero\\wallets"), "Monero wallets"),
        st(crate::hide!(b"nkbihfbeogaeaoehlefnkodbefgpgknn"), "a browser wallet (MetaMask)"),
        st(crate::hide!(b"bfnaelmomeimhlpmgjnjophhpkkoljpa"), "a browser wallet (Phantom)"),
        st(crate::hide!(b"egjidjbpglichdcondbcbdnbeeppgdph"), "a browser wallet (Trust)"),
        st(crate::hide!(b"hnfanknocfeofbddgcijnmhnfnkdnaad"), "a browser wallet (Coinbase)"),
        st(crate::hide!(b"fhbohimaelbohpjbbldcngcnapndodjp"), "a browser wallet (Binance)"),
    ]
}

fn tokens() -> Vec<Store> {
    vec![
        st(crate::hide!(b"\\discord\\local storage\\leveldb"), "your Discord login"),
        st(crate::hide!(b"\\discordcanary\\local storage"), "your Discord login"),
        st(crate::hide!(b"\\discordptb\\local storage"), "your Discord login"),
        st(crate::hide!(b"\\telegram desktop\\tdata"), "your Telegram session"),
        st(crate::hide!(b"login data"), "the browser's saved passwords"),
        st(crate::hide!(b"\\network\\cookies"), "the browser's logged-in sessions"),
        st(crate::hide!(b"web data"), "the browser's saved cards and forms"),
        st(crate::hide!(b"\\local state"), "the browser's master key"),
        st(crate::hide!(b"key4.db"), "Firefox's password key"),
        st(crate::hide!(b"logins.json"), "Firefox's saved passwords"),
        st(crate::hide!(b"cookies.sqlite"), "Firefox's logged-in sessions"),
        st(crate::hide!(b"loginusers.vdf"), "your Steam login"),
        st(crate::hide!(b"\\slack\\local storage\\leveldb"), "your Slack login"),
        st(crate::hide!(b"\\signal\\sql"), "your Signal messages"),
        st(crate::hide!(b"\\element\\local storage"), "your Element/Matrix login"),
        st(crate::hide!(b"\\skype\\local storage"), "your Skype login"),
    ]
}

/// File names that are a stolen copy when they turn up in a drop zone (also kept scrambled).
fn copy_names(kind: Kind) -> Vec<String> {
    match kind {
        Kind::Wallet => vec![crate::hide!(b"wallet.dat"), crate::hide!(b"seed.seco"), crate::hide!(b"exodus.wallet")],
        Kind::Token => vec![
            crate::hide!(b"login data"),
            crate::hide!(b"cookies"),
            crate::hide!(b"web data"),
            crate::hide!(b"local state"),
            crate::hide!(b"key4.db"),
            crate::hide!(b"logins.json"),
            crate::hide!(b"cookies.sqlite"),
            crate::hide!(b"loginusers.vdf"),
            crate::hide!(b"tdata"),
        ],
    }
}

/// The stores' own homes (a file there is not a copy).
fn homes() -> Vec<String> {
    vec![
        crate::hide!(b"\\user data\\"),
        crate::hide!(b"\\opera software\\"),
        crate::hide!(b"\\mozilla\\firefox\\"),
        crate::hide!(b"\\discord"),
        crate::hide!(b"\\telegram desktop\\"),
        crate::hide!(b"\\steam\\"),
        crate::hide!(b"\\slack\\"),
        crate::hide!(b"\\signal\\"),
        crate::hide!(b"\\exodus\\"),
        crate::hide!(b"\\electrum\\"),
        "\\programdata\\angel\\".into(),
        "\\packages\\".into(),
    ]
}

/// The programs that own those files (reading them is their job).
const OWNERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "firefox.exe", "msedgewebview2.exe",
    "discord.exe", "discordcanary.exe", "discordptb.exe", "update.exe", "telegram.exe", "steam.exe", "steamwebhelper.exe",
    "slack.exe", "signal.exe", "element.exe", "skype.exe",
    "exodus.exe", "electrum.exe", "atomic wallet.exe", "bitcoin-qt.exe", "monero-wallet-gui.exe", "coinomi.exe", "guarda.exe",
    "angel-engine.exe", "angel-ui.exe", "searchprotocolhost.exe", "searchindexer.exe", "msmpeng.exe", "mpcmdrun.exe",
];

fn stores(kind: Kind) -> Vec<Store> {
    match kind {
        Kind::Wallet => wallets(),
        Kind::Token => tokens(),
    }
}

fn category(kind: Kind) -> Category {
    match kind {
        Kind::Wallet => Category::WalletFile,
        Kind::Token => Category::TokenTheft,
    }
}

/// Walk folders with 4 threads: every file goes to `file`, links are not followed, each root goes at
/// most its number of folders deep. Stops after `limit` or when told to. -> (files seen, finished?)
pub fn walk(roots: Vec<(PathBuf, u32)>, limit: Duration, stop: impl Fn() -> bool + Sync, now: impl Fn(&str) + Sync, file: impl Fn(&std::fs::DirEntry) + Sync) -> (u64, bool) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    let t0 = Instant::now();
    let work = std::sync::Mutex::new((roots, 0usize)); // folders to read, threads busy with one
    let (files, all) = (AtomicU64::new(0), AtomicBool::new(true));
    std::thread::scope(|sc| {
        for _ in 0..4 {
            sc.spawn(|| loop {
                if stop() || t0.elapsed() > limit {
                    if !work.lock().unwrap_or_else(|e| e.into_inner()).0.is_empty() {
                        all.store(false, SeqCst);
                    }
                    return;
                }
                let next = {
                    let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
                    let n = w.0.pop();
                    if n.is_none() && w.1 == 0 {
                        return;
                    }
                    w.1 += usize::from(n.is_some());
                    n
                };
                let Some((dir, depth)) = next else {
                    std::thread::sleep(Duration::from_millis(3));
                    continue;
                };
                now(&dir.to_string_lossy());
                let mut more = vec![];
                for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                    let Ok(t) = e.file_type() else { continue };
                    if t.is_symlink() {
                        continue;
                    }
                    if t.is_dir() {
                        if depth > 0 {
                            more.push((e.path(), depth - 1));
                        }
                    } else {
                        files.fetch_add(1, SeqCst);
                        file(&e);
                    }
                }
                let mut w = work.lock().unwrap_or_else(|e| e.into_inner());
                w.0.append(&mut more);
                w.1 -= 1;
            });
        }
    });
    (files.load(SeqCst), all.load(SeqCst))
}

/// Deep scan: read the drop zones now and list every copy of a store file: (path, what it is).
pub fn scan_copies(kind: Kind, limit: Duration, stop: impl Fn() -> bool + Sync, now: impl Fn(&str) + Sync) -> (Vec<(String, &'static str)>, u64, bool) {
    let found = std::sync::Mutex::new(vec![]);
    let (files, all) = walk(drop_zones().into_iter().map(|d| (d, 64)).collect(), limit, stop, now, |e| {
        let p = e.path().to_string_lossy().to_string();
        if let Some(what) = judge_copy(kind, &p) {
            found.lock().unwrap_or_else(|e| e.into_inner()).push((p, what));
        }
    });
    let mut found = found.into_inner().unwrap_or_else(|e| e.into_inner());
    found.sort();
    (found, files, all)
}

/// The complete browser profile this file lives in: many apps keep one of their own. A lone copied
/// file has none.
pub fn whole_profile(path: &str) -> Option<PathBuf> {
    let state = crate::hide!(b"local state");
    std::path::Path::new(path).ancestors().skip(1).take(5).find(|d| d.join(&state).is_file() && d.join("Default").join("Preferences").is_file()).map(|d| d.to_path_buf())
}

/// Folders stealers stage their loot in.
fn drop_zones() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from(r"C:\Users\Public"), PathBuf::from(r"C:\ProgramData"), PathBuf::from(r"C:\Windows\Temp")];
    for p in reg::profiles() {
        for sub in [r"AppData\Local\Temp", "Desktop", "Downloads", "Documents"] {
            let d = PathBuf::from(&p).join(sub);
            if d.is_dir() {
                v.push(d);
            }
        }
    }
    v
}

/// Live folder watch (ReadDirectoryChangesW, overlapped, whole tree).
mod watch {
    use std::path::{Path, PathBuf};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Storage::FileSystem::*;
    use windows::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects};
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    pub struct Dir {
        root: PathBuf,
        h: HANDLE,
        ev: HANDLE,
        ov: Box<OVERLAPPED>,
        buf: Box<[u32; 16384]>,
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            unsafe {
                let _ = CancelIoEx(self.h, Some(&*self.ov));
                let _ = CloseHandle(self.h);
                let _ = CloseHandle(self.ev);
            }
        }
    }

    impl Dir {
        pub fn open(root: &Path) -> Option<Dir> {
            let w: Vec<u16> = root.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
            unsafe {
                let h = CreateFileW(
                    PCWSTR(w.as_ptr()),
                    FILE_LIST_DIRECTORY.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    None,
                )
                .ok()?;
                let ev = CreateEventW(None, true, false, PCWSTR::null()).ok()?;
                let mut d = Dir { root: root.to_path_buf(), h, ev, ov: Box::new(OVERLAPPED::default()), buf: Box::new([0u32; 16384]) };
                d.arm().then_some(d)
            }
        }

        fn arm(&mut self) -> bool {
            *self.ov = OVERLAPPED::default();
            self.ov.hEvent = self.ev;
            unsafe {
                ReadDirectoryChangesW(
                    self.h,
                    self.buf.as_mut_ptr() as *mut _,
                    (self.buf.len() * 4) as u32,
                    true,
                    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                    None,
                    Some(&mut *self.ov),
                    None,
                )
                .is_ok()
            }
        }

        /// Files created or renamed into place since the last call.
        fn take(&mut self) -> Vec<PathBuf> {
            let mut out = vec![];
            let mut n = 0u32;
            unsafe {
                if GetOverlappedResult(self.h, &*self.ov, &mut n, false).is_ok() && n > 0 {
                    let base = self.buf.as_ptr() as *const u8;
                    let mut off = 0usize;
                    loop {
                        let info = &*(base.add(off) as *const FILE_NOTIFY_INFORMATION);
                        let len = info.FileNameLength as usize / 2;
                        let name = String::from_utf16_lossy(std::slice::from_raw_parts(info.FileName.as_ptr(), len));
                        if info.Action == FILE_ACTION_ADDED || info.Action == FILE_ACTION_RENAMED_NEW_NAME {
                            out.push(self.root.join(name));
                        }
                        if info.NextEntryOffset == 0 {
                            break;
                        }
                        off += info.NextEntryOffset as usize;
                    }
                }
            }
            self.arm();
            out
        }
    }

    /// Wait up to `ms` for any folder to change; returns the new paths.
    pub fn wait(dirs: &mut [Dir], ms: u32) -> Vec<PathBuf> {
        if dirs.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(ms as u64));
            return vec![];
        }
        let evs: Vec<HANDLE> = dirs.iter().map(|d| d.ev).take(64).collect();
        let r = unsafe { WaitForMultipleObjects(&evs, false, ms) };
        if r == WAIT_TIMEOUT || r.0 >= WAIT_OBJECT_0.0 + evs.len() as u32 {
            return vec![];
        }
        let mut out = vec![];
        for d in dirs.iter_mut() {
            if unsafe { windows::Win32::System::Threading::WaitForSingleObject(d.ev, 0) } == WAIT_OBJECT_0 {
                out.extend(d.take());
            }
        }
        out
    }
}

/// A command line that names one of the stores, from a program that is not its owner.
pub fn judge_cmd(kind: Kind, image: &str, cmd: &str) -> Option<(&'static str, Severity)> {
    let exe = image.rsplit('\\').next().unwrap_or(image).to_lowercase();
    if OWNERS.contains(&exe.as_str()) {
        return None;
    }
    let l = cmd.to_lowercase();
    let all = stores(kind);
    let matched: Vec<&Store> = all.iter().filter(|s| l.contains(s.mark.as_str())).collect();
    let first = matched.first()?;
    // copying / archiving / uploading / encoding it is worse than just naming it
    let grab = [
        "copy", "xcopy", "robocopy", "compress-archive", "compress", "makecab", "7z", "rar", "zip", "tar ", "curl", "wget",
        "invoke-webrequest", "iwr ", "invoke-restmethod", "net.webclient", "start-bitstransfer", "upload", "scp ", "get-content",
        "type ", "readallbytes", "readalltext", "certutil", "out-file", "-enc", "frombase64string",
    ]
    .iter()
    .any(|w| l.contains(w));
    // a command that names TWO OR MORE different stores is enumerating them: that is a stealer, not an app.
    let multi = matched.len() >= 2;
    let critical = grab || multi || kind == Kind::Wallet;
    Some((first.what, if critical { Severity::Critical } else { Severity::High }))
}

/// Legit browser automation (Puppeteer, Playwright, headless Chrome) launches a throwaway
/// Chrome/Chromium profile under Temp, so Chrome itself writes a Cookies / Login Data file in
/// its NORMAL in-profile spot. That is the tool's own live profile, not a stealer's copied-out
/// loot, so a store file inside one of these profiles is never a theft.
const AUTOMATION_PROFILES: &[&str] = &[
    "puppeteer_dev_chrome_profile",
    "playwright",
    "chromiumdev_profile",
    "chrome-headless-shell",
    "ms-playwright",
];

/// A new file in a drop zone that is a copy of a store.
pub fn judge_copy(kind: Kind, path: &str) -> Option<&'static str> {
    let l = path.to_lowercase();
    // your own browser automation's throwaway profile — not an info-stealer
    if AUTOMATION_PROFILES.iter().any(|a| l.contains(a)) {
        return None;
    }
    let name = l.rsplit('\\').next().unwrap_or("");
    let names = copy_names(kind);
    let hit = |p: &str| names.iter().any(|n| n == p);
    if !hit(name) {
        // a whole copied folder: ...\Temp\x\tdata\..., ...\exodus.wallet\...
        let parts: Vec<&str> = l.split('\\').collect();
        if !parts[..parts.len().saturating_sub(1)].iter().any(|p| hit(p)) {
            return None;
        }
    }
    // the stores' own homes are not copies
    if homes().iter().any(|h| l.contains(h.as_str())) {
        return None;
    }
    let all = stores(kind);
    let s = all.iter().find(|s| {
        let m = s.mark.trim_start_matches('\\');
        name.contains(m) || m.contains(name) || l.contains(s.mark.as_str())
    });
    Some(s.map(|s| s.what).unwrap_or(all[0].what))
}

pub fn run(ctx: &Ctx, kind: Kind) {
    let cat = category(kind);
    // theft repeats are a NEW attack each time: re-alert every run, with a count, and only skip a
    // true duplicate of the same event inside a 3-second burst.
    let mut hits: HashMap<String, (u32, Instant)> = HashMap::new();
    let burst = Duration::from_secs(3);
    let mut dirs: Vec<watch::Dir> = drop_zones().iter().filter_map(|d| watch::Dir::open(d)).collect();
    let mut known: HashSet<u32> = procs::snapshot().into_keys().collect();
    let mut last_procs = Instant::now();
    let mut last_dirs = Instant::now();
    while !ctx.stopping() {
        // 1. copies dropped into staging folders (live)
        for p in watch::wait(&mut dirs, 250) {
            let ps = p.to_string_lossy().to_string();
            if let Some(what) = judge_copy(kind, &ps) {
                // a genuine browser making its own files in its own Temp profile is not a copy
                if kind == Kind::Token && ownprofile::made_by_browser(&ps) {
                    continue;
                }
                if let Some(n) = again(&mut hits, &format!("copy|{ps}"), burst) {
                    ctx.report(
                        Alert::new(cat, Severity::Critical, format!("A copy of {what} appeared in a drop folder{}", repeat_tag(n)))
                            .detail(format!("Something copied {what} to {ps}. Info-stealers copy these files out before they upload them. If you did not do this, change those passwords / move those funds from a clean PC."))
                            .path(ps),
                    );
                }
            }
        }
        // 2. new programs that name the stores (twice a second)
        if last_procs.elapsed() >= Duration::from_millis(500) {
            last_procs = Instant::now();
            let now = procs::snapshot();
            for (pid, pr) in &now {
                if known.contains(pid) {
                    continue;
                }
                let Some(cmd) = reg::command_line(*pid) else { continue };
                let image = angel_core::win::process_path(*pid).unwrap_or_else(|| pr.name.clone());
                if let Some((what, sev)) = judge_cmd(kind, &image, &cmd) {
                    if let Some(n) = again(&mut hits, &format!("cmd|{}|{}", pr.name, cmd), burst) {
                        ctx.report(
                            Alert::new(cat, sev, format!("{} went after {what}{}", pr.name, repeat_tag(n)))
                                .detail(format!("'{}' is not the program those files belong to, yet its command line names them: {}", pr.name, cmd.chars().take(400).collect::<String>()))
                                .path(image)
                                .process(pr.name.clone())
                                .pid(*pid)
                                .evidence(angel_core::report::COMMAND, cmd.clone()),
                        );
                    }
                }
            }
            known = now.into_keys().collect();
        }
        // new user profiles / folders that did not exist at start
        if last_dirs.elapsed() >= Duration::from_secs(120) {
            last_dirs = Instant::now();
            dirs = drop_zones().iter().filter_map(|d| watch::Dir::open(d)).collect();
        }
        // obey the owner's scan load
        if !ctx.wait(Duration::from_millis(0)) {
            return;
        }
    }
}

pub fn run_wallets(ctx: &Ctx) {
    run(ctx, Kind::Wallet)
}

pub fn run_tokens(ctx: &Ctx) {
    run(ctx, Kind::Token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automation_profiles_are_not_theft() {
        // your own browser automation's throwaway Chrome profile under Temp -> no alert
        for p in [
            r"C:\Users\user\AppData\Local\Temp\puppeteer_dev_chrome_profile-stUHT1\Default\Network\Cookies",
            r"C:\Users\user\AppData\Local\Temp\playwright_chromiumdev_profile-abc\Default\Login Data",
            r"C:\Users\x\AppData\Local\ms-playwright\chromium-1\Default\Network\Cookies",
        ] {
            assert_eq!(judge_copy(Kind::Token, p), None, "should ignore automation profile: {p}");
        }
        // a real info-stealer dropping the same file into a loose loot folder -> still an alert
        assert!(judge_copy(Kind::Token, r"C:\Users\x\AppData\Local\Temp\loot\Network\Cookies").is_some());
        assert!(judge_copy(Kind::Token, r"C:\Users\Public\exfil\cookies.sqlite").is_some());
    }

    #[test]
    fn judges() {
        assert!(judge_cmd(Kind::Token, r"C:\x\powershell.exe", r#"powershell copy "C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data" $env:TEMP\x"#).is_some());
        assert!(judge_cmd(Kind::Token, r"C:\Program Files\Google\Chrome\Application\chrome.exe", r#"chrome.exe --user-data-dir="...\Login Data""#).is_none());
        assert!(judge_cmd(Kind::Wallet, r"C:\x\cmd.exe", r"cmd /c type C:\Users\a\AppData\Roaming\Exodus\exodus.wallet\seed.seco").is_some());
        assert!(judge_copy(Kind::Token, r"C:\Users\a\AppData\Local\Temp\grab\Login Data").is_some());
        assert!(judge_copy(Kind::Token, r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data").is_none());
        assert!(judge_copy(Kind::Token, r"C:\Users\a\AppData\Local\Temp\notes.txt").is_none());
        assert!(judge_copy(Kind::Wallet, r"C:\Users\Public\w\wallet.dat").is_some());
        assert!(judge_copy(Kind::Token, r"C:\Users\Public\x\tdata\key_datas").is_some());
        // a program that merely NAMES one store (no grab verb) is High
        assert_eq!(judge_cmd(Kind::Token, r"C:\x\a.exe", r"a.exe login data").unwrap().1, Severity::High);
        // naming SEVERAL stores at once = enumerating them = a stealer = Critical even without a grab verb
        assert_eq!(judge_cmd(Kind::Token, r"C:\x\a.exe", r"a.exe login data key4.db cookies.sqlite").unwrap().1, Severity::Critical);
    }

    #[test]
    fn repeats_re_alert_with_a_rising_count() {
        let mut hits = HashMap::new();
        let short = Duration::from_millis(30);
        // first time -> alert as #1
        assert_eq!(again(&mut hits, "copy|x", short), Some(1));
        // the very same event again inside the burst -> stays quiet (no double on one copy)
        assert_eq!(again(&mut hits, "copy|x", short), None);
        // a real re-run after the burst window -> alerts again, count climbs
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(again(&mut hits, "copy|x", short), Some(2));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(again(&mut hits, "copy|x", short), Some(3));
        // a different target is tracked on its own
        assert_eq!(again(&mut hits, "copy|y", short), Some(1));
        assert_eq!(repeat_tag(1), "");
        assert!(repeat_tag(2).contains("2nd"));
        assert!(repeat_tag(3).contains("3rd"));
    }
}
