//! angel-sim: HARMLESS attacker simulator for ANGEL's sandbox tests. It copies what attackers DO,
//! without any harm: it opens a port and accepts nobody, writes the clipboard, and starts `ping`.
//!   angel-sim listen <port> <secs>            open a TCP port to the network (like a backdoor / RAT)
//!   angel-sim clip-set <text> <hold_ms>       put text on the clipboard as its owner (like a clipper)
//!   angel-sim as <name.exe> <args...>         run a copy of itself under another name (e.g. AnyDesk.exe)
//!   angel-sim spawn <exe> <args...>           start a program and wait for it (a "remote session" running a shell)

use std::time::Duration;
use windows::core::w;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::UI::WindowsAndMessaging::{CreateWindowExW, WINDOW_EX_STYLE, WINDOW_STYLE};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("listen") => listen(a[2].parse().unwrap(), a[3].parse().unwrap()),
        Some("clip-set") => clip_set(&a[2], a[3].parse().unwrap()),
        Some("as") => run_as(&a[2], &a[3..]),
        Some("spawn") => std::process::Command::new(&a[2]).args(&a[3..]).status().map(|_| ()).map_err(|e| e.to_string()),
        _ => Err("usage: listen | clip-set | as | spawn".into()),
    };
    if let Err(e) = r {
        eprintln!("angel-sim: {e}");
        std::process::exit(1);
    }
}

fn listen(port: u16, secs: u64) -> Result<(), String> {
    let _l = std::net::TcpListener::bind(("0.0.0.0", port)).map_err(|e| e.to_string())?;
    println!("listening on 0.0.0.0:{port} for {secs} s (accepting nobody)");
    std::thread::sleep(Duration::from_secs(secs));
    Ok(())
}

fn clip_set(text: &str, hold_ms: u64) -> Result<(), String> {
    unsafe {
        // a (hidden) window of ours becomes the clipboard owner, like a clipper's
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), w!("sim"), WINDOW_STYLE(0), 0, 0, 0, 0, None, None, None, None).map_err(|e| e.to_string())?;
        let mut ok = false;
        for _ in 0..20 {
            if OpenClipboard(Some(hwnd)).is_ok() {
                ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !ok {
            return Err("clipboard busy".into());
        }
        let _ = EmptyClipboard();
        let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let g = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2).map_err(|e| e.to_string())?;
        let p = GlobalLock(g) as *mut u16;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
        let _ = GlobalUnlock(g);
        SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(g.0))).map_err(|e| e.to_string())?;
        let _ = CloseClipboard();
        let _ = HWND::default();
    }
    std::thread::sleep(Duration::from_millis(hold_ms));
    Ok(())
}

fn run_as(name: &str, args: &[String]) -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join("angel-sim");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let copy = dir.join(name);
    std::fs::copy(&me, &copy).map_err(|e| e.to_string())?;
    std::process::Command::new(copy).args(args).status().map(|_| ()).map_err(|e| e.to_string())
}
