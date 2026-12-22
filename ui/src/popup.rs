//! The alert, as a floating transparent PNG: NO window, NO border, NO background. Only the glowing CRT
//! warning writing (owner's reference) is drawn straight onto the desktop with per-pixel alpha
//! (a Windows "layered" window); black = fully see-through. It glitches ~12 times a second.
//! Click [ DISMISS ] to clear this one alert; hold it for 2 s to clear every waiting alert at once.
//! [ COPY ALL ] or right-click on the writing = copy the whole analysis; [ COPY PATH ] = only the file path.
//! Never takes the keyboard focus. Every alert is also saved as a transparent PNG (spool\png\<seq>.png).

use crate::crt::{self, Base, Fonts, Rng, View};
use crate::{spool, Args};
use angel_core::alert::Alert;
use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject, AC_SRC_ALPHA, AC_SRC_OVER, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, BLENDFUNCTION, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows::Win32::UI::WindowsAndMessaging::*;

const W: f32 = 480.0;
const H: f32 = 460.0; // room for long headlines (extra lines)
const FRAME_MS: u32 = 85;
/// glitch entrance / exit: fast frames while it breaks in or out
const FAST_MS: u32 = 16;
const INTRO_MS: u128 = 320;
const OUTRO_MS: u128 = 170;
const BURST_MS: u128 = 200; // a new alert arriving while one is open
const HOLD_MS: u128 = 2000; // hold [ DISMISS ] this long to clear EVERY alert at once (a quick click clears just one)
/// whole alert size (owner: smaller); 1.0 = the reference size
const SIZE: f32 = 0.8;

/// The quoted argument for `explorer.exe` that SHOWS a flagged path, or None if nothing sensible
/// exists. A file -> select it; a folder -> open it; a vanished target (temp stealer files are
/// deleted fast) -> open the nearest ancestor folder that still exists. The path is always quoted,
/// so a folder with spaces ("Program Files (x86)", "User Data") is never mis-parsed into Documents.
pub fn explorer_arg(p: &str) -> Option<String> {
    let path = std::path::Path::new(p);
    if path.is_file() {
        Some(format!("/select,\"{p}\""))
    } else if path.is_dir() {
        Some(format!("\"{p}\""))
    } else {
        path.ancestors().skip(1).find(|d| !d.as_os_str().is_empty() && d.is_dir()).map(|d| format!("\"{}\"", d.display()))
    }
}

/// where the owner last dragged the alert (screen px), kept between alerts
fn pos_file() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("ANGEL").join("popup_pos.txt")
}

struct State {
    args: Args,
    dir: PathBuf,
    items: Vec<(PathBuf, Alert)>,
    idx: usize,
    fonts: Fonts,
    base: Option<Base>,
    dirty: bool,
    rng: Rng,
    s: f32,
    w: usize,
    h: usize,
    x: i32,
    y: i32,
    ticks: u32,
    /// the alert chime is ON (owner can mute it from the alert itself)
    sound: bool,
    /// shrunk to the small chip; `chip` = its box in the window
    mini: bool,
    chip: [f32; 4],
    copied: Option<(Instant, crt::Hit)>,
    /// set while the left button is held down on [ DISMISS ]; after 2 s every alert is cleared at once
    hold: Option<Instant>,
    /// when the entrance (or a new-alert burst) started, and how long it lasts
    born: (Instant, u128),
    leaving: Option<Instant>,
    mem: HDC,
    bmp: HBITMAP,
    old: HGDIOBJ,
    bits: *mut u8,
}

thread_local! {
    static ST: RefCell<Option<State>> = const { RefCell::new(None) };
}

pub fn icon_data() -> eframe::egui::IconData {
    let img = image::load_from_memory(include_bytes!("../../../assets/logo/star_64.png")).unwrap().to_rgba8();
    let (w, h) = img.dimensions();
    eframe::egui::IconData { rgba: img.into_raw(), width: w, height: h }
}

pub fn run(args: Args) -> Result<(), String> {
    let _guard = match crate::single_instance(&format!("popup-{}", args.pipes)) {
        Some(g) => g,
        None => return Ok(()),
    };
    let items = spool::list(&args.spool);
    if items.is_empty() {
        return Ok(()); // nothing to warn about
    }
    // minimised = starts as the small chip, silently
    let prefs = crate::prefs::Prefs::load();
    if prefs.sound && !prefs.minimized {
        chime();
    }
    let fonts = Fonts::load().ok_or("Windows fonts not found")?;
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let s = (windows::Win32::UI::HiDpi::GetDpiForSystem() as f32 / 96.0).max(1.0) * SIZE;
        let (wpx, hpx) = ((W * s) as usize, (H * s) as usize);
        // far top-right of the main screen
        let (l, t, r, b) = crate::theme::work_area();
        let x = (r - wpx as f32 - 8.0 * s).max(l) as i32;
        let y = (t + 44.0 * s).min(b - hpx as f32).max(t) as i32; // top-right corner, below window title bars
        // the place the owner dragged it to last time (kept on screen)
        let (x, y) = std::fs::read_to_string(pos_file())
            .ok()
            .and_then(|t| { let mut it = t.split_whitespace().filter_map(|v| v.parse::<i32>().ok()); Some((it.next()?, it.next()?)) })
            .map(|(px, py)| (px.clamp(l as i32 - wpx as i32 / 2, r as i32 - wpx as i32 / 2), py.clamp(t as i32, b as i32 - 40)))
            .unwrap_or((x, y));

        let hinst = GetModuleHandleW(None).map_err(|e| e.to_string())?;
        let class = w!("ANGEL_WARNING");
        let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: hinst.into(), lpszClassName: class, hCursor: LoadCursorW(None, IDC_SIZEALL).unwrap_or_default(), ..Default::default() };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class,
            w!("ANGEL alert"),
            WS_POPUP,
            x,
            y,
            wpx as i32,
            hpx as i32,
            None,
            None,
            Some(hinst.into()),
            None,
        )
        .map_err(|e| e.to_string())?;

        // one 32-bit premultiplied bitmap, reused for every frame
        let screen = GetDC(None);
        let mem = CreateCompatibleDC(Some(screen));
        let mut bi = BITMAPINFO::default();
        bi.bmiHeader = BITMAPINFOHEADER { biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32, biWidth: wpx as i32, biHeight: -(hpx as i32), biPlanes: 1, biBitCount: 32, biCompression: BI_RGB.0, ..Default::default() };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let bmp = CreateDIBSection(Some(screen), &bi, DIB_RGB_COLORS, &mut bits, None, 0).map_err(|e| e.to_string())?;
        let old = SelectObject(mem, bmp.into());
        ReleaseDC(None, screen);

        ST.with(|st| {
            *st.borrow_mut() = Some(State {
                args: args.clone(),
                dir: args.spool.clone(),
                items,
                idx: 0,
                fonts,
                base: None,
                dirty: true,
                rng: Rng::new(angel_core::now_secs()),
                s,
                w: wpx,
                h: hpx,
                x,
                y,
                ticks: 0,
                sound: prefs.sound,
                mini: prefs.minimized,
                chip: [0.0; 4],
                copied: None,
                hold: None,
                born: (Instant::now(), if prefs.minimized { 1 } else { INTRO_MS }),
                leaving: None,
                mem,
                bmp,
                old,
                bits: bits as *mut u8,
            })
        });
        paint(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        SetTimer(Some(hwnd), 1, FAST_MS, None);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        ST.with(|st| {
            if let Some(s) = st.borrow_mut().take() {
                SelectObject(s.mem, s.old);
                let _ = DeleteObject(s.bmp.into());
                let _ = DeleteDC(s.mem);
            }
        });
    }
    Ok(())
}

/// Draw one glitch frame and hand it to Windows with per-pixel alpha.
fn paint(hwnd: HWND) {
    ST.with(|st| {
        let mut g = st.borrow_mut();
        let Some(s) = g.as_mut() else { return };
        let copied = s.copied.filter(|c| c.0.elapsed() < Duration::from_secs(2)).map(|c| c.1);
        if s.mini && !s.dirty && s.leaving.is_none() {
            return; // the chip stands still
        }
        if s.mini && s.leaving.is_none() {
            let right = crate::theme::work_area().2 - s.x as f32;
            let (b, chip) = crt::build_mini(&s.fonts, s.items.len(), right.max(s.w as f32 / 2.0), s.w, s.h, s.s);
            s.base = Some(b);
            s.chip = chip;
            s.dirty = false;
        } else if s.dirty || s.base.is_none() {
            s.idx = s.idx.min(s.items.len().saturating_sub(1));
            let alert = s.items.get(s.idx).map(|i| &i.1);
            let b = crt::build(&s.fonts, &View { alert, index: s.idx, count: s.items.len(), hover: None, copied, muted: !s.sound }, s.w, s.h, s.s);
            if let Some(a) = alert {
                let png = s.dir.join("png").join(format!("{:012}.png", a.seq));
                if a.seq > 0 && !png.exists() && copied.is_none() {
                    crt::save_png(&b, &png, s.s);
                }
            }
            s.base = Some(b);
            s.dirty = false;
        }
        let mut px = crt::frame(s.base.as_ref().unwrap(), &mut s.rng, s.s);
        if s.mini {
            crt::pill(&mut px, s.w, s.chip);
        }
        let p = match s.leaving {
            Some(t) => 1.0 - t.elapsed().as_millis() as f32 / OUTRO_MS as f32,
            // holding [ DISMISS ]: the whole alert glitches harder the longer it is held,
            // building to the explode when the time is up (feedback, so it never feels dead)
            None => match s.hold {
                Some(h) => 1.0 - (h.elapsed().as_millis() as f32 / HOLD_MS as f32).clamp(0.0, 1.0) * 0.9,
                None if s.mini => 1.0,
                None => s.born.0.elapsed().as_millis() as f32 / s.born.1 as f32,
            },
        };
        crt::glitch_transition(&mut px, s.w, s.h, p, &mut s.rng, s.s);
        // RGBA premultiplied -> BGRA premultiplied
        let dst = unsafe { std::slice::from_raw_parts_mut(s.bits, s.w * s.h * 4) };
        for (d, p) in dst.chunks_exact_mut(4).zip(px.chunks_exact(4)) {
            d[0] = p[2];
            d[1] = p[1];
            d[2] = p[0];
            d[3] = p[3];
        }
        let blend = BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, BlendFlags: 0, SourceConstantAlpha: 255, AlphaFormat: AC_SRC_ALPHA as u8 };
        let pt = POINT { x: s.x, y: s.y };
        let size = SIZE { cx: s.w as i32, cy: s.h as i32 };
        let src = POINT { x: 0, y: 0 };
        unsafe {
            let screen = GetDC(None);
            let _ = UpdateLayeredWindow(hwnd, Some(screen), Some(&pt), Some(&size), Some(s.mem), Some(&src), COLORREF(0), Some(&blend), ULW_ALPHA);
            ReleaseDC(None, screen);
        }
    });
}

/// Open the Windows tool where the owner can look at what the alert is about. Only viewers are
/// opened (Windows asks for admin consent itself); ANGEL changes nothing.
/// for the ANGEL app's alert page
/// The owner's alert chime (soft notification, silence trimmed so it hits at once, a little quieter).
/// Played from memory, asynchronously: the pop-up never waits for it.
static CHIME: &[u8] = include_bytes!("../../../assets/sound/alert.wav");

fn chime() {
    use windows::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_MEMORY, SND_NODEFAULT};
    unsafe {
        let _ = PlaySoundW(PCWSTR(CHIME.as_ptr() as *const u16), None, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
    }
}
pub fn open_viewer_pub(target: &str) {
    open_viewer(target)
}

fn open_viewer(target: &str) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    let run = |file: &str, params: &str| -> bool {
        let f: Vec<u16> = file.encode_utf16().chain(Some(0)).collect();
        let p: Vec<u16> = params.encode_utf16().chain(Some(0)).collect();
        let r = unsafe { ShellExecuteW(None, w!("open"), PCWSTR(f.as_ptr()), if params.is_empty() { PCWSTR::null() } else { PCWSTR(p.as_ptr()) }, PCWSTR::null(), SW_SHOWNORMAL) };
        r.0 as isize > 32
    };
    match target {
        // Local Users and Groups: every account (hidden ones too) and every group's members
        "accounts" => {
            if !run("lusrmgr.msc", "") {
                run("ms-settings:otherusers", "");
            }
        }
        "rdp" => {
            run("SystemPropertiesRemote.exe", "");
        }
        "tasks" => {
            run("taskschd.msc", "");
        }
        "services" => {
            run("services.msc", "");
        }
        t => {
            if let Some(key) = t.strip_prefix("reg:") {
                // Registry Editor opens at its last key: point that at this key, then open it
                let full = if let Some(r) = key.strip_prefix(r"HKLM\") {
                    format!(r"Computer\HKEY_LOCAL_MACHINE\{r}")
                } else if let Some(r) = key.strip_prefix(r"HKU\") {
                    format!(r"Computer\HKEY_USERS\{r}")
                } else if let Some(r) = key.strip_prefix(r"HKCU\") {
                    format!(r"Computer\HKEY_CURRENT_USER\{r}")
                } else {
                    format!(r"Computer\{key}")
                };
                let v: Vec<u16> = full.encode_utf16().chain(Some(0)).collect();
                unsafe {
                    use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
                    let _ = RegSetKeyValueW(HKEY_CURRENT_USER, w!(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit"), w!("LastKey"), REG_SZ.0, Some(v.as_ptr() as *const _), (v.len() * 2) as u32);
                }
                run("regedit.exe", "");
            }
        }
    }
}

/// Everything about an alert as text: what ANGEL wrote down plus, when the command runs a script file
/// on this PC, what is in that file now (read with your own rights, never by the service).
pub fn analysis(a: &Alert) -> String {
    let mut extra = vec![];
    if let Some(f) = a.part(angel_core::report::SCRIPT_FILE).filter(|f| f.as_bytes().get(1..3).is_some_and(|b| b == b":\\" || b == b":/")) {
        use std::io::Read;
        let mut b = vec![];
        let text = match std::fs::File::open(f).and_then(|h| h.take(64_000).read_to_end(&mut b)) {
            // Windows scripts are often saved as UTF-16
            Ok(_) if b.starts_with(&[0xFF, 0xFE]) => String::from_utf16_lossy(&b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()),
            Ok(_) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => "The file is not there any more, or it cannot be read.".into(),
        };
        extra.push(("What is in the script file now".to_string(), angel_core::report::cut(text.trim_start_matches('\u{FEFF}'), 30_000)));
    }
    // Windows line ends: Notepad and every chat show the lines right
    a.report(&extra).replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Plain text straight to the Windows clipboard (clip.exe left an invisible mark in front of it).
pub fn copy_to_clipboard(text: &str) {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    let v: Vec<u16> = text.encode_utf16().filter(|c| *c != 0).chain(Some(0)).collect();
    unsafe {
        // another program may hold the clipboard for a moment
        if !(0..20).any(|_| OpenClipboard(None).is_ok() || { std::thread::sleep(Duration::from_millis(15)); false }) {
            return;
        }
        if let Ok(h) = GlobalAlloc(GMEM_MOVEABLE, v.len() * 2) {
            let p = GlobalLock(h) as *mut u16;
            if !p.is_null() {
                std::ptr::copy_nonoverlapping(v.as_ptr(), p, v.len());
                let _ = GlobalUnlock(h);
                let _ = EmptyClipboard();
                // Windows owns the memory once it took it
                if SetClipboardData(13, Some(HANDLE(h.0))).is_err() {
                    let _ = GlobalFree(Some(h));
                }
            }
        }
        let _ = CloseClipboard();
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => {
            let mut close = false;
            ST.with(|st| {
                if let Some(s) = st.borrow_mut().as_mut() {
                    s.ticks += 1;
                    // held [ DISMISS ] the full 2 s: clear EVERY waiting alert at once, then glitch out
                    if s.hold.map(|h| h.elapsed().as_millis() >= HOLD_MS).unwrap_or(false) {
                        for (p, _) in s.items.drain(..) {
                            spool::dismiss(&p);
                        }
                        s.hold = None;
                        unsafe { let _ = windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture(); }
                        s.leaving.get_or_insert_with(Instant::now);
                        unsafe { SetTimer(Some(hwnd), 1, FAST_MS, None) };
                    }
                    let animating = s.leaving.is_some() || s.hold.is_some() || s.born.0.elapsed().as_millis() < s.born.1;
                    // look for new alerts about 4 times a second
                    if !animating && s.ticks % 3 == 0 {
                        // minimised / opened again from the chip, the tray or the ANGEL app
                        let p = crate::prefs::Prefs::load();
                        s.sound = p.sound;
                        if p.minimized != s.mini {
                            s.mini = p.minimized;
                            s.dirty = true;
                            s.born = (Instant::now(), if s.mini { 1 } else { BURST_MS });
                            unsafe { SetTimer(Some(hwnd), 1, FAST_MS, None) };
                        }
                        let fresh = spool::list(&s.dir);
                        if fresh.len() != s.items.len() {
                            if fresh.len() > s.items.len() {
                                s.idx = fresh.len() - 1; // jump to the new one, with a glitch burst
                                s.born = (Instant::now(), if s.mini { 1 } else { BURST_MS });
                                if s.sound && !s.mini {
                                    chime();
                                }
                                unsafe { SetTimer(Some(hwnd), 1, FAST_MS, None) };
                            }
                            s.items = fresh;
                            s.dirty = true;
                        }
                        if s.items.is_empty() {
                            s.leaving = Some(Instant::now());
                            unsafe { SetTimer(Some(hwnd), 1, FAST_MS, None) };
                        }
                    }
                    if let Some(t) = s.leaving {
                        close = t.elapsed().as_millis() >= OUTRO_MS;
                    } else if !animating && s.ticks % 3 == 1 {
                        unsafe { SetTimer(Some(hwnd), 1, FRAME_MS, None) }; // back to the calm glitch speed
                    }
                    if s.copied.map(|(t, _)| t.elapsed() > Duration::from_secs(2) && t.elapsed() < Duration::from_millis(2500)).unwrap_or(false) {
                        s.dirty = true;
                    }
                }
            });
            if close {
                let _ = DestroyWindow(hwnd);
            } else {
                paint(hwnd);
            }
            LRESULT(0)
        }
        WM_MOUSEACTIVATE => LRESULT(MA_NOACTIVATE as isize), // never steal focus from what you are doing
        WM_LBUTTONDOWN => {
            // the chip: a click opens the alerts again, a drag moves it
            let place = || ST.with(|st| st.borrow().as_ref().map(|s| (s.mini, s.x, s.y)));
            if let Some((true, x, y)) = place() {
                SendMessageW(hwnd, WM_NCLBUTTONDOWN, Some(WPARAM(HTCAPTION as usize)), Some(LPARAM(0)));
                if place() == Some((true, x, y)) {
                    let mut p = crate::prefs::Prefs::load();
                    p.minimized = false;
                    p.save();
                }
                ST.with(|st| if let Some(s) = st.borrow_mut().as_mut() { s.dirty = true; });
                return LRESULT(0);
            }
            // grab anywhere that is not a button = drag the alert
            let (mx, my) = ((lp.0 & 0xFFFF) as i16 as f32, ((lp.0 >> 16) & 0xFFFF) as i16 as f32);
            let hit = ST.with(|st| st.borrow().as_ref().and_then(|s| s.base.as_ref()).and_then(|b| b.hits.iter().find(|(_, r)| mx >= r[0] && mx <= r[2] && my >= r[1] && my <= r[3]).map(|h| h.0)));
            match hit {
                // press-and-hold [ DISMISS ] for 2 s to clear every alert at once (glitch builds as you hold)
                Some(crt::Hit::Dismiss) => ST.with(|st| {
                    if let Some(s) = st.borrow_mut().as_mut() {
                        s.hold = Some(Instant::now());
                        s.dirty = true;
                        unsafe {
                            let _ = windows::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd); // keep the hold even if the hand drifts off the button
                            SetTimer(Some(hwnd), 1, FAST_MS, None); // animate the build-up smoothly
                        }
                    }
                }),
                Some(_) => {} // other buttons act on release
                None => {
                    let _ = windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
                    SendMessageW(hwnd, WM_NCLBUTTONDOWN, Some(WPARAM(HTCAPTION as usize)), Some(LPARAM(0)));
                }
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            // hand over buttons, move-arrows everywhere else
            let mut p = POINT::default();
            let _ = GetCursorPos(&mut p);
            let on_button = ST.with(|st| st.borrow().as_ref().and_then(|s| s.base.as_ref().map(|b| (b, s.x, s.y))).map(|(b, x, y)| { let (mx, my) = ((p.x - x) as f32, (p.y - y) as f32); b.hits.iter().any(|(_, r)| mx >= r[0] && mx <= r[2] && my >= r[1] && my <= r[3]) }).unwrap_or(false)) || ST.with(|st| st.borrow().as_ref().is_some_and(|s| s.mini));
            let _ = SetCursor(LoadCursorW(None, if on_button { IDC_HAND } else { IDC_SIZEALL }).ok());
            LRESULT(1)
        }
        WM_MOVE => {
            let (nx, ny) = ((lp.0 & 0xFFFF) as i16 as i32, ((lp.0 >> 16) & 0xFFFF) as i16 as i32);
            ST.with(|st| {
                if let Some(s) = st.borrow_mut().as_mut() {
                    s.x = nx;
                    s.y = ny;
                }
            });
            LRESULT(0)
        }
        WM_EXITSIZEMOVE => {
            let p = ST.with(|st| st.borrow().as_ref().map(|s| (s.x, s.y)));
            if let Some((x, y)) = p {
                let f = pos_file();
                if let Some(d) = f.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                let _ = std::fs::write(f, format!("{x} {y}"));
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let (mx, my) = ((lp.0 & 0xFFFF) as i16 as f32, ((lp.0 >> 16) & 0xFFFF) as i16 as f32);
            let mut close = false;
            let mut open: Option<String> = None;
            let mut inspect: Option<String> = None;
            let mut copy: Option<String> = None;
            let mut settings: Option<Args> = None;
            ST.with(|st| {
                if let Some(s) = st.borrow_mut().as_mut() {
                    if s.hold.take().is_some() {
                        // released before the 2 s were up: a quick click dismisses just this one (below)
                        unsafe { let _ = windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture(); }
                        s.dirty = true; // snap the glitch back to calm
                    }
                    let hit = s.base.as_ref().and_then(|b| b.hits.iter().find(|(_, r)| mx >= r[0] && mx <= r[2] && my >= r[1] && my <= r[3]).map(|h| h.0));
                    let cur = s.items.get(s.idx).cloned();
                    match hit {
                        Some(crt::Hit::Settings) => settings = Some(s.args.clone()),
                        // mute / unmute the chime, saved so every future alert obeys it
                        Some(crt::Hit::Mute) => {
                            s.sound = !s.sound;
                            let mut p = crate::prefs::Prefs::load();
                            p.sound = s.sound;
                            p.save();
                        }
                        // minimise: shrink to the small chip (WM_TIMER sees the setting). ANGEL keeps
                        // watching; new alerts only raise the chip's number until it is clicked.
                        Some(crt::Hit::Minimize) => {
                            let mut p = crate::prefs::Prefs::load();
                            p.minimized = true;
                            p.save();
                        }
                        Some(crt::Hit::Close) => close = true, // hides; alerts stay waiting
                        Some(crt::Hit::Prev) => s.idx = s.idx.saturating_sub(1),
                        Some(crt::Hit::Next) => s.idx = (s.idx + 1).min(s.items.len().saturating_sub(1)),
                        Some(crt::Hit::Copy) => {
                            copy = cur.and_then(|c| c.1.path);
                            s.copied = Some((Instant::now(), crt::Hit::Copy));
                        }
                        Some(crt::Hit::CopyAll) => {
                            copy = cur.map(|c| analysis(&c.1));
                            s.copied = Some((Instant::now(), crt::Hit::CopyAll));
                        }
                        Some(crt::Hit::Open) => open = cur.and_then(|c| c.1.path),
                        Some(crt::Hit::Inspect) => {
                            inspect = cur.and_then(|c| c.1.inspect);
                            if inspect.as_deref().is_some_and(|i| i.starts_with("angel:")) {
                                inspect = None;
                                settings = Some(s.args.clone()); // the ANGEL app (scan results)
                            }
                        }
                        Some(crt::Hit::Dismiss) => {
                            // a quick click clears just THIS alert (hold 2 s to clear them all - WM_TIMER)
                            if s.idx < s.items.len() {
                                let (p, _) = s.items.remove(s.idx);
                                spool::dismiss(&p);
                            }
                            close = s.items.is_empty();
                        }
                        None => {}
                    }
                    s.dirty = true;
                }
            });
            if let Some(a) = settings {
                crate::spawn_self("panel", &a); // the owner's control panel (password + recovery key)
            }
            if let Some(p) = copy {
                copy_to_clipboard(&p);
            }
            if let Some(p) = open {
                use std::os::windows::process::CommandExt;
                // explorer only SHOWS the item; nothing is run or changed. The path MUST be quoted,
                // or a folder with a space ("Program Files (x86)", "User Data") is mis-parsed and
                // explorer silently opens Documents instead. Many stealer targets are in a temp
                // folder that is deleted moments later (e.g. a puppeteer_dev_chrome_profile), so the
                // file AND its folder can be gone by the time you click: open the nearest folder
                // that still exists so Open always lands somewhere, never silently nothing.
                if let Some(a) = explorer_arg(&p) {
                    let _ = std::process::Command::new("explorer.exe").raw_arg(a).spawn();
                }
            }
            if let Some(i) = inspect {
                open_viewer(&i);
            }
            if close {
                // glitch out, then the timer closes the window
                ST.with(|st| {
                    if let Some(s) = st.borrow_mut().as_mut() {
                        s.leaving.get_or_insert_with(Instant::now);
                    }
                });
                SetTimer(Some(hwnd), 1, FAST_MS, None);
            }
            paint(hwnd);
            LRESULT(0)
        }
        WM_RBUTTONUP => {
            let text = ST.with(|st| st.borrow().as_ref().and_then(|s| s.items.get(s.idx).map(|i| analysis(&i.1))));
            if let Some(p) = text {
                copy_to_clipboard(&p);
                ST.with(|st| {
                    if let Some(s) = st.borrow_mut().as_mut() {
                        s.copied = Some((Instant::now(), crt::Hit::CopyAll));
                        s.dirty = true;
                    }
                });
                paint(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

#[allow(dead_code)]
fn _unused(_: PCWSTR) {}

#[cfg(test)]
mod tests {
    use super::explorer_arg;
    #[test]
    fn open_folder_always_lands_somewhere() {
        // a real file -> select it
        let exe = std::env::current_exe().unwrap().to_string_lossy().to_string();
        assert!(explorer_arg(&exe).unwrap().starts_with("/select,\""));
        // a real folder -> open it, quoted, not /select
        let tmp = std::env::temp_dir().to_string_lossy().to_string();
        let d = explorer_arg(&tmp).unwrap();
        assert!(d.starts_with('"') && !d.starts_with("/select"));
        // a vanished temp target (file AND its folders gone) -> walk up to the nearest real folder,
        // never nothing, and never a /select on the dead leaf
        let gone = std::env::temp_dir().join("angel_no_such_dir_xyz").join("Default").join("Network").join("Cookies");
        let arg = explorer_arg(&gone.to_string_lossy()).expect("should fall back to an existing folder");
        assert!(!arg.starts_with("/select"));
        assert!(!arg.contains("Cookies") && !arg.contains("angel_no_such_dir_xyz"));
        // nothing for an empty path
        assert!(explorer_arg("").is_none());
    }
}
