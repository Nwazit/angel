//! CLIPBOARD HIJACK watcher. Runs inside the tray (the clipboard belongs to the user's session; the
//! engine service cannot see it). Windows tells a hidden window about every clipboard change, so it
//! costs nothing while idle. It only READS the clipboard, never changes it.
//!
//! Rule: you copy a crypto address, and within 5 s it is replaced by a DIFFERENT address of the same
//! coin, written by a program that is NOT the window you are using (and not the program you copied
//! from). That is exactly what clipper malware does. The alert names the program that wrote it.

use angel_core::alert::{Alert, Category, Severity};
use angel_core::detect::{self, Coin};
use angel_core::proto::{Request, Response};
use angel_core::win;
use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::w;
use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::DataExchange::{AddClipboardFormatListener, CloseClipboard, GetClipboardData, GetClipboardOwner, OpenClipboard};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::WindowsAndMessaging::*;

const WINDOW: Duration = Duration::from_secs(5);

struct Last {
    coin: Coin,
    addr: String,
    at: Instant,
    writer: u32,
}

struct St {
    pipes: String,
    spool: PathBuf,
    main_tid: u32,
    last: Option<Last>,
}

thread_local! {
    static ST: RefCell<Option<St>> = const { RefCell::new(None) };
}

/// Start watching (call on the tray's GUI thread: the hidden window lives on it).
pub fn start(pipes: &str, spool: PathBuf, main_tid: u32) -> Result<(), String> {
    unsafe {
        let hinst = GetModuleHandleW(None).map_err(|e| e.to_string())?;
        let class = w!("ANGEL_CLIPWATCH");
        let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: hinst.into(), lpszClassName: class, ..Default::default() };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, w!("ANGEL clipboard watch"), WINDOW_STYLE(0), 0, 0, 0, 0, Some(HWND_MESSAGE), None, Some(hinst.into()), None)
            .map_err(|e| e.to_string())?;
        ST.with(|s| *s.borrow_mut() = Some(St { pipes: pipes.to_string(), spool, main_tid, last: None }));
        AddClipboardFormatListener(hwnd).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn pid_of(h: HWND) -> u32 {
    let mut pid = 0u32;
    if !h.is_invalid() {
        unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
    }
    pid
}

/// The clipboard text (only short texts: addresses are under 120 characters).
fn read_text(hwnd: HWND) -> Option<String> {
    unsafe {
        let mut opened = false;
        for _ in 0..8 {
            if OpenClipboard(Some(hwnd)).is_ok() {
                opened = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        if !opened {
            return None;
        }
        let mut out = None;
        if let Ok(h) = GetClipboardData(CF_UNICODETEXT.0 as u32) {
            let g = HGLOBAL(h.0);
            let p = GlobalLock(g) as *const u16;
            if !p.is_null() {
                let mut n = 0usize;
                while n < 200 && *p.add(n) != 0 {
                    n += 1;
                }
                if n < 200 {
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                }
                let _ = GlobalUnlock(g);
            }
        }
        let _ = CloseClipboard();
        out
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_CLIPBOARDUPDATE {
        let writer = GetClipboardOwner().map(pid_of).unwrap_or(0);
        let fg = pid_of(GetForegroundWindow());
        let text = read_text(hwnd);
        on_change(text.as_deref(), writer, fg);
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wp, lp)
}

/// The rule (separate from Windows so it can be tested): returns the alert to send, if any.
pub fn judge(last: &mut Option<Last>, text: Option<&str>, writer: u32, fg: u32, now: Instant) -> Option<(Coin, String, String, u32, Duration)> {
    let Some(t) = text.map(str::trim) else {
        *last = None;
        return None;
    };
    let Some(coin) = detect::crypto_kind(t) else {
        *last = None;
        return None;
    };
    let mut hit = None;
    if let Some(l) = last.as_ref() {
        let swapped = l.coin == coin && l.addr != t && now.duration_since(l.at) <= WINDOW;
        let background_writer = writer == 0 || writer != fg; // not the app you are typing in
        let other_program = writer == 0 || writer != l.writer;
        if swapped && background_writer && other_program && writer != std::process::id() {
            hit = Some((coin, l.addr.clone(), t.to_string(), writer, now.duration_since(l.at)));
        }
    }
    *last = Some(Last { coin, addr: t.to_string(), at: now, writer });
    hit
}

fn on_change(text: Option<&str>, writer: u32, fg: u32) {
    let hit = ST.with(|s| s.borrow_mut().as_mut().and_then(|st| judge(&mut st.last, text, writer, fg, Instant::now())));
    let Some((coin, mine, theirs, wpid, after)) = hit else { return };
    let (pipes, spool, tid) = ST.with(|s| s.borrow().as_ref().map(|st| (st.pipes.clone(), st.spool.clone(), st.main_tid))).unwrap();
    // signature + hash can take a moment: off the GUI thread
    std::thread::spawn(move || {
        let mut d = format!(
            "You copied the {} address {mine}. {} ms later a background program replaced it with {theirs}. If you paste now, the money goes to the attacker. ",
            coin.name(),
            after.as_millis()
        );
        if detect::lookalike(&mine, &theirs) {
            d += "The fake one starts and ends like yours, so a quick look would not notice. ";
        }
        d += "Copy the address again from the real source and check every character. ANGEL did not change your clipboard.";
        let mut a = Alert::new(Category::ClipboardHijack, Severity::Critical, format!("Your {} address in the clipboard was swapped", coin.name())).detail(d);
        match (wpid != 0).then(|| win::process_path(wpid)).flatten() {
            Some(path) => a = a.program(&win::program_info(&path), wpid),
            None => a = a.process(if wpid == 0 { "hidden writer (no window)".to_string() } else { format!("pid {wpid}") }),
        }
        // through the engine (signed log + the clipboard switch); if it is down, show it anyway
        let sent = matches!(angel_core::pipe::request(&format!("{pipes}-control"), &Request::Report { alert: a.clone() }), Ok(Response::Ok));
        if !sent {
            crate::spool::put(&spool, &a);
            unsafe {
                let _ = PostThreadMessageW(tid, WM_APP + 1, WPARAM(0), LPARAM(0));
            }
        }
    });
}

#[allow(dead_code)]
fn _unused(_: HANDLE) {}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "0x52908400098527886E0F7030069857D2E4169EE7";
    const B: &str = "0x5290FFFF0985278860000030069857D2E4169EE7";

    #[test]
    fn swap_by_background_program_is_caught() {
        let t0 = Instant::now();
        let mut last = None;
        // you copy A in the browser (pid 100, the window you use)
        assert!(judge(&mut last, Some(A), 100, 100, t0).is_none());
        // 300 ms later pid 666 (not your window) writes B
        let hit = judge(&mut last, Some(B), 666, 100, t0 + Duration::from_millis(300)).expect("caught");
        assert_eq!(hit.3, 666);
        assert_eq!(hit.1, A);
    }

    #[test]
    fn your_own_copies_are_quiet() {
        let t0 = Instant::now();
        let mut last = None;
        judge(&mut last, Some(A), 100, 100, t0);
        // you copy another address in the same app
        assert!(judge(&mut last, Some(B), 100, 100, t0 + Duration::from_secs(1)).is_none());
        // you copy one in another app that you are using now (foreground)
        assert!(judge(&mut last, Some(A), 200, 200, t0 + Duration::from_secs(2)).is_none());
        // after more than 5 s
        let mut last2 = None;
        judge(&mut last2, Some(A), 100, 100, t0);
        assert!(judge(&mut last2, Some(B), 666, 100, t0 + Duration::from_secs(9)).is_none());
        // a different coin, or ordinary text in between
        let mut last3 = None;
        judge(&mut last3, Some(A), 100, 100, t0);
        judge(&mut last3, Some("hello"), 666, 100, t0 + Duration::from_millis(100));
        assert!(judge(&mut last3, Some(B), 666, 100, t0 + Duration::from_millis(200)).is_none());
        let mut last4 = None;
        judge(&mut last4, Some(A), 100, 100, t0);
        assert!(judge(&mut last4, Some("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"), 666, 100, t0 + Duration::from_millis(200)).is_none());
    }
}
