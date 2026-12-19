//! Tray part: always running in the user's session, almost no CPU (it sleeps in GetMessage until something happens).
//! It only trusts an engine that lives in the same folder as itself (a fake engine is ignored and reported).

use crate::{spawn_self, spool, Args};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::pipe;
use angel_core::proto::Event;
use std::io::BufReader;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, PostThreadMessageW, TranslateMessage, MSG, WM_APP, WM_QUIT};

const WM_ALERT: u32 = WM_APP + 1;
const WM_STATE: u32 = WM_APP + 2;

fn icon() -> Icon {
    let img = image::load_from_memory(include_bytes!("../../../assets/logo/star_64.png")).unwrap().to_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).unwrap()
}

fn engine_trusted(f: &std::fs::File) -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let want = me.with_file_name("angel-engine.exe");
    match pipe::server_of(f) {
        Some((_, Some(img))) => {
            let a = std::fs::canonicalize(&img).unwrap_or_else(|_| img.clone().into());
            let b = std::fs::canonicalize(&want).unwrap_or(want);
            if a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase() {
                Ok(())
            } else {
                Err(img)
            }
        }
        Some((pid, None)) => {
            // a SYSTEM service hides its path from a normal user: accept only if it is the ANGEL service process
            if service_pid() == Some(pid) { Ok(()) } else { Err(format!("pid {pid}")) }
        }
        None => Err("unknown".into()),
    }
}

fn service_pid() -> Option<u32> {
    let out = std::process::Command::new("sc.exe").args(["queryex", angel_core::SERVICE_NAME]).creation_flags_no_window().output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines().find(|l| l.trim_start().starts_with("PID")).and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().parse().ok())
}

/// false only when Windows says the ANGEL service does not exist (error 1060), never on other errors.
fn service_exists() -> bool {
    match std::process::Command::new("sc.exe").args(["query", angel_core::SERVICE_NAME]).creation_flags_no_window().output() {
        Ok(o) => o.status.code() != Some(1060),
        Err(_) => true,
    }
}

trait NoWindow {
    fn creation_flags_no_window(&mut self) -> &mut Self;
}
impl NoWindow for std::process::Command {
    fn creation_flags_no_window(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.creation_flags(0x0800_0000)
    }
}

pub fn run(args: Args) -> Result<(), String> {
    let _guard = match crate::single_instance(&format!("tray-{}", args.pipes)) {
        Some(g) => g,
        None => return Ok(()), // already running
    };
    std::fs::create_dir_all(&args.spool).map_err(|e| e.to_string())?;
    let main_tid = unsafe { GetCurrentThreadId() };
    let state = Arc::new(AtomicU32::new(0)); // 0 = connecting, 1 = connected, 2 = lost
    // reader thread: engine -> spool -> wake main thread
    {
        let pipes = args.pipes.clone();
        let spool_dir = args.spool.clone();
        let state = state.clone();
        std::thread::spawn(move || {
            let name = format!("{pipes}-events");
            let mut lost_since: Option<Instant> = None;
            let mut warned_lost = false;
            let mut warned_fake = false;
            loop {
                match pipe::connect(&name, 2000) {
                    Ok(f) => match engine_trusted(&f) {
                        Ok(()) => {
                            state.store(1, Ordering::SeqCst);
                            unsafe { let _ = PostThreadMessageW(main_tid, WM_STATE, Default::default(), Default::default()); }
                            lost_since = None;
                            warned_lost = false;
                            let mut rd = BufReader::new(f);
                            while let Ok(line) = pipe::read_line(&mut rd, 1 << 20) {
                                if let Ok(Event::Alert(a)) = serde_json::from_slice::<Event>(&line) {
                                    // Updates are NOT a desktop pop-up (those are what fake-update malware
                                    // mimics). They show as a banner inside the app; the engine logs them.
                                    if a.category == Category::UpdateAvailable {
                                        continue;
                                    }
                                    spool::put(&spool_dir, &a);
                                    unsafe { let _ = PostThreadMessageW(main_tid, WM_ALERT, Default::default(), Default::default()); }
                                }
                            }
                        }
                        Err(who) => {
                            drop(f);
                            if !warned_fake {
                                warned_fake = true;
                                spool::put(&spool_dir, &Alert::new(Category::AgentTamper, Severity::Critical, "A FAKE ANGEL engine is talking to you")
                                    .detail("A program that is not ANGEL took ANGEL's alert channel, maybe to show you fake 'all clear' or to hide real alerts.")
                                    .path(who));
                                unsafe { let _ = PostThreadMessageW(main_tid, WM_ALERT, Default::default(), Default::default()); }
                            }
                        }
                    },
                    Err(_) => {}
                }
                // ANGEL was removed by its owner (no service any more): the tray leaves too
                if pipes == "angel" && !service_exists() {
                    unsafe { let _ = PostThreadMessageW(main_tid, WM_QUIT, Default::default(), Default::default()); }
                    return;
                }
                state.store(2, Ordering::SeqCst);
                unsafe { let _ = PostThreadMessageW(main_tid, WM_STATE, Default::default(), Default::default()); }
                let since = *lost_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(60) && !warned_lost {
                    warned_lost = true;
                    spool::put(&spool_dir, &Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's engine is not answering")
                        .detail("For over a minute the ANGEL engine has not answered. It may have been stopped or blocked. It normally comes back by itself within a minute."));
                    unsafe { let _ = PostThreadMessageW(main_tid, WM_ALERT, Default::default(), Default::default()); }
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }

    let menu = Menu::new();
    let status = MenuItem::new("ANGEL is starting…", false, None);
    let show = MenuItem::new("Show alerts", true, None);
    let panel = MenuItem::new("⚙  Open ANGEL", true, None); // opens the owner's control panel (password + recovery key)
    let _ = menu.append_items(&[&status, &PredefinedMenuItem::separator(), &show, &panel]);
    // Left click on the icon opens the ANGEL app straight away; the menu stays on right-click.
    let tray = TrayIconBuilder::new().with_tooltip("ANGEL").with_icon(icon()).with_menu(Box::new(menu)).with_menu_on_left_click(false).build().map_err(|e| e.to_string())?;

    // clipboard hijack watcher (zero CPU while idle; reports through the engine)
    if let Err(e) = crate::clipwatch::start(&args.pipes, args.spool.clone(), main_tid) {
        spool::put(&args.spool, &Alert::new(Category::AgentTamper, Severity::Medium, "ANGEL could not watch the clipboard").detail(e));
    }

    // alerts that arrived while no UI was running
    if !spool::list(&args.spool).is_empty() {
        spawn_self("popup", &args);
    }
    let mut msg = MSG::default();
    loop {
        let r = unsafe { GetMessageW(&mut msg, None, 0, 0) };
        if r.0 <= 0 {
            break;
        }
        if msg.hwnd.is_invalid() && msg.message == WM_ALERT {
            spawn_self("popup", &args); // a second pop-up process exits at once if one is open
        } else if msg.hwnd.is_invalid() && msg.message == WM_STATE {
            let (txt, tip) = match state.load(Ordering::SeqCst) {
                1 => ("ANGEL is watching", "ANGEL - watching"),
                2 => ("ANGEL engine NOT reachable", "ANGEL - engine not reachable"),
                _ => ("ANGEL is starting…", "ANGEL"),
            };
            status.set_text(txt);
            let _ = tray.set_tooltip(Some(tip));
        } else {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == show.id() {
                spawn_self("popup", &args);
            } else if ev.id == panel.id() {
                spawn_self("panel", &args);
            }
        }
        // a plain left click on the tray icon opens the ANGEL app (the panel), no menu needed
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                spawn_self("panel", &args);
            }
        }
    }
    Ok(())
}
