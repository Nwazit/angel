//! Owner control panel, iPhone-Settings look (light gray background, white grouped cards, green switches).
//! Locked until the master password AND the recovery key are given. Then: one switch per check, how often
//! each check looks, the scan load, live memory / CPU, test alert, log check, stop.
//! The owner session ends by itself after 5 minutes.

use crate::theme::{self, bold};
use crate::Args;
use angel_core::config::{FREQ_NAMES, LOAD_NAMES};
use angel_core::pipe;
use angel_core::alert::{Alert, Category, Severity};
use angel_core::proto::{InspectRow, Inspection, ModuleState, Request, Response, Status};
use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const W: f32 = 460.0;
const H: f32 = 780.0;

// iOS system colours
const BG: Color32 = Color32::from_rgb(242, 242, 247);
const CARD: Color32 = Color32::WHITE;
const SEP: Color32 = Color32::from_rgb(222, 222, 227);
const INK: Color32 = Color32::from_rgb(0, 0, 0);
const GRAY: Color32 = Color32::from_rgb(142, 142, 147);
const GRAY2: Color32 = Color32::from_rgb(199, 199, 204);
const FIELD: Color32 = Color32::from_rgb(238, 238, 241);
const GREEN: Color32 = Color32::from_rgb(52, 199, 89);
const RED: Color32 = Color32::from_rgb(255, 59, 48);
const BLUE: Color32 = Color32::from_rgb(0, 122, 255);
const DARK: Color32 = Color32::from_rgb(28, 28, 30);

pub fn run(args: Args) -> Result<(), String> {
    let _guard = match crate::single_instance(&format!("panel-{}", args.pipes)) {
        Some(g) => g,
        None => return Ok(()),
    };
    // OpenGL first (light); without a usable graphics card (VMs, Windows Sandbox, some remote
    // sessions) OpenGL is missing, so fall back to Direct3D, which also runs on Windows' software renderer
    let mut errors = vec![];
    for renderer in [eframe::Renderer::Glow, eframe::Renderer::Wgpu] {
        let opts = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("ANGEL control")
                .with_inner_size([W, H])
                .with_decorations(false)
                .with_transparent(false)
                .with_resizable(false)
                .with_icon(crate::popup::icon_data()),
            centered: true,
            renderer,
            ..Default::default()
        };
        let ctl = format!("{}-control", args.pipes);
        let (args, auto_pw) = (args.clone(), args.auto_pw.clone());
        let r = eframe::run_native(
            "ANGEL control",
            opts,
            Box::new(move |cc| {
                theme::setup(&cc.egui_ctx);
                light_style(&cc.egui_ctx);
                let img = image::load_from_memory(include_bytes!("../../../assets/logo/angel_wide_480.png")).unwrap().to_rgba8();
                let (w, h) = img.dimensions();
                let logo = cc.egui_ctx.load_texture("angel-logo-big", egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw()), egui::TextureOptions::LINEAR);
                // the winged ANGEL eye (transparent, no text), for the small page headers
                let eye_img = image::load_from_memory(include_bytes!("../../../assets/logo/angel_256.png")).unwrap().to_rgba8();
                let (ew, eh) = eye_img.dimensions();
                let eye = cc.egui_ctx.load_texture("angel-eye", egui::ColorImage::from_rgba_unmultiplied([ew as usize, eh as usize], eye_img.as_raw()), egui::TextureOptions::LINEAR);
                let mut p = Panel {
                    ctl,
                    logo,
                    eye,
                    pw: String::new(),
                    confirm_stop: false,
                    token: None,
                    msg: None,
                    status: None,
                    busy: None,
                    last_status: Instant::now() - Duration::from_secs(60),
                    log_report: None,
                    styled: false,
                    cpu: None,
                    cpu_pct: None,
                    status_rx: None,
                    ctx: cc.egui_ctx.clone(),
                    tab: Tab::Home,
                    detail: None,
                    full: None,
                    full_rx: None,
                    copied_at: None,
                    opened: (0, 0),
                    inspect: None,
                    dismissed_update: None,
                    alerts: vec![],
                    alerts_rx: None,
                    alerts_at: Instant::now() - Duration::from_secs(60),
                    scan_res: vec![],
                    scan_rx: None,
                    scan_at: Instant::now() - Duration::from_secs(60),
                    filter: 0,
                    auto_pw: auto_pw.clone(),
                    tried_auto: false,
                    no_gate: args.open,
                    args: args.clone(),
                    prefs: crate::prefs::Prefs::load(),
                    waiting: 0,
                    icons: Default::default(),
                    scroll_y: 0.0,
                    waiting_at: Instant::now() - Duration::from_secs(60),
                };
                p.refresh();
                Ok(Box::new(p))
            }),
        );
        match r {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(format!("{renderer:?}: {e}")),
        }
    }
    let msg = format!("ANGEL could not open its settings window.\n\n{}", errors.join("\n"));
    let w: Vec<u16> = msg.encode_utf16().chain(Some(0)).collect();
    unsafe {
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        MessageBoxW(None, windows::core::PCWSTR(w.as_ptr()), windows::core::w!("ANGEL"), MB_OK | MB_ICONERROR);
    }
    Err(errors.join(" | "))
}

fn light_style(ctx: &egui::Context) {
    let mut style = (*ctx.global_style()).clone();
    let mut v = egui::Visuals::light();
    v.panel_fill = BG;
    v.window_fill = BG;
    v.extreme_bg_color = FIELD;
    v.override_text_color = Some(INK);
    v.selection.bg_fill = Color32::from_rgb(180, 213, 255);
    v.selection.stroke = Stroke::new(1.0, BLUE);
    v.text_cursor.stroke = Stroke::new(2.0, BLUE);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.noninteractive] {
        w.corner_radius = 10.into();
        w.bg_stroke = Stroke::NONE;
    }
    v.widgets.inactive.bg_fill = FIELD;
    v.widgets.inactive.weak_bg_fill = FIELD;
    v.widgets.hovered.bg_fill = FIELD;
    v.widgets.hovered.weak_bg_fill = FIELD;
    v.widgets.active.bg_fill = FIELD;
    v.widgets.active.weak_bg_fill = FIELD;
    style.visuals = v;
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    // a click on a row's text is a click on the row, not a text selection
    style.interaction.selectable_labels = false;
    ctx.set_global_style(style);
}

/// Has the engine itself said that it is protected by a password? Unknown or down = no.
fn needs_password(status: &Option<Result<Status, String>>) -> bool {
    matches!(status, Some(Ok(s)) if !s.open)
}

enum Job {
    Auth,
    Set,
    Test,
    Verify,
    Stop,
    Scan,
}

struct Panel {
    args: Args,
    prefs: crate::prefs::Prefs,
    waiting: usize,
    waiting_at: Instant,
    /// program pictures already loaded (None = it has none)
    icons: std::collections::HashMap<String, Option<egui::TextureHandle>>,
    /// how far the current page is scrolled (px from top), to freeze a live list while it is read
    scroll_y: f32,
    ctl: String,
    logo: egui::TextureHandle,
    eye: egui::TextureHandle,
    pw: String,
    /// "Stop ANGEL" is asking for confirmation
    confirm_stop: bool,
    token: Option<(String, Instant)>,
    msg: Option<(String, bool)>, // (text, is_error)
    status: Option<Result<Status, String>>,
    busy: Option<(Job, mpsc::Receiver<Result<Response, String>>)>,
    last_status: Instant,
    log_report: Option<String>,
    styled: bool,
    /// last (cpu seconds, when) to turn the engine's CPU time into a %
    cpu: Option<(f64, Instant)>,
    cpu_pct: Option<f64>,
    status_rx: Option<mpsc::Receiver<Result<Response, String>>>,
    ctx: egui::Context,
    tab: Tab,
    /// an alert opened full page (from any list)
    detail: Option<Alert>,
    /// the same alert with its whole evidence, read from the signed log when it is opened
    full: Option<Alert>,
    full_rx: Option<Answer>,
    copied_at: Option<Instant>,
    /// how many alert / watcher pages were opened: each opening starts at the top
    opened: (u32, u32),
    alerts: Vec<Alert>,
    alerts_rx: Option<mpsc::Receiver<Result<Response, String>>>,
    alerts_at: Instant,
    scan_res: Vec<Alert>,
    scan_rx: Option<mpsc::Receiver<Result<Response, String>>>,
    scan_at: Instant,
    filter: usize,
    /// test-only auto-unlock password (from --password); None in the real install
    auto_pw: Option<String>,
    tried_auto: bool,
    /// test-only: no gate at all (from --open); false in the real install
    no_gate: bool,
    /// the per-watcher deep view, when one is open
    inspect: Option<InspectView>,
    /// Version the owner dismissed from the top banner (the update stays available, just hidden).
    dismissed_update: Option<String>,
}

type Answer = mpsc::Receiver<Result<Response, String>>;

/// State of the open watcher page: what is there now, the deep scan, and its history.
struct InspectView {
    topic: String,
    /// 0 = now, 1 = deep scan, 2 = history
    page: usize,
    now: Option<Inspection>,
    /// a fresher Now read held back while the user reads / scrolls, applied when it is safe
    pending_now: Option<Inspection>,
    deep: Option<Inspection>,
    history: Option<Vec<Alert>>,
    error: Option<String>,
    rx: [Option<Answer>; 3],
    asked: [Instant; 3],
    search: String,
    group: Option<String>,
    only_flagged: bool,
    /// the opened row
    open: Option<String>,
    show: usize,
}

const ROWS: usize = 150;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Home,
    Alerts,
    Scan,
    Settings,
}

impl Panel {
    /// Ask the engine for its status on a helper thread: the window never waits for the engine
    /// (a missing or slow engine must not freeze it into "Not Responding").
    fn refresh(&mut self) {
        self.last_status = Instant::now();
        if self.status_rx.is_some() {
            return; // one question at a time
        }
        let (tx, rx) = mpsc::channel();
        let ctl = self.ctl.clone();
        let c = self.ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(pipe::request(&ctl, &Request::Status));
            c.request_repaint();
        });
        self.status_rx = Some(rx);
    }

    fn take_status(&mut self) {
        let Some(rx) = &self.status_rx else { return };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err("status thread ended".into()),
        };
        self.status_rx = None;
        self.status = Some(match res {
            Ok(Response::Status(s)) => {
                // engine in no-password mode -> never ask for a password (installed or test build)
                if s.open {
                    self.no_gate = true;
                }
                let now = Instant::now();
                if let Some((c0, t0)) = self.cpu {
                    let dt = now.duration_since(t0).as_secs_f64();
                    if dt > 0.5 {
                        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
                        self.cpu_pct = Some(((s.cpu_secs - c0) / dt / cores * 100.0).max(0.0));
                    }
                }
                self.cpu = Some((s.cpu_secs, now));
                Ok(s)
            }
            Ok(r) => Err(format!("{r:?}")),
            Err(e) => Err(e),
        });
    }
    fn send(&mut self, job: Job, req: Request, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let ctl = self.ctl.clone();
        let c = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(pipe::request(&ctl, &req));
            c.request_repaint();
        });
        self.busy = Some((job, rx));
    }

    fn token(&self) -> Option<String> {
        self.token.as_ref().filter(|t| t.1 > Instant::now()).map(|t| t.0.clone())
    }

    /// Open a watcher's page.
    fn open_inspect(&mut self, topic: &str) {
        let old = Instant::now() - Duration::from_secs(60);
        self.opened.1 += 1;
        self.inspect = Some(InspectView {
            topic: topic.into(),
            page: 0,
            now: None,
            pending_now: None,
            deep: None,
            history: None,
            error: None,
            rx: [None, None, None],
            asked: [old; 3],
            search: String::new(),
            group: None,
            only_flagged: false,
            open: None,
            show: ROWS,
        });
        self.ask_inspect(0, false);
        self.ask_inspect(1, false); // a deep scan done earlier is still there
        self.ask_inspect(2, false);
    }

    /// Ask the engine for one part of the page on a helper thread; the window never waits.
    fn ask_inspect(&mut self, part: usize, start: bool) {
        let (Some(token), Some(iv)) = (self.token(), self.inspect.as_mut()) else { return };
        if iv.rx[part].is_some() && !start {
            return;
        }
        iv.asked[part] = Instant::now();
        let topic = iv.topic.clone();
        let req = match part {
            0 => Request::Inspect { token, topic },
            1 => Request::DeepInspect { token, topic, start },
            _ => Request::TopicHistory { token, topic, limit: 5000 },
        };
        let (tx, rx) = mpsc::channel();
        let (ctl, c) = (self.ctl.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(pipe::request(&ctl, &req));
            c.request_repaint();
        });
        iv.rx[part] = Some(rx);
    }

    fn take_inspect(&mut self) {
        let scroll_y = self.scroll_y;
        let Some(iv) = &mut self.inspect else { return };
        // the live Now list is held still while a row is open or the page is scrolled down, so it
        // cannot reorder under the reader; the newest read is kept in pending_now and applied below.
        let frozen = iv.page == 0 && (iv.open.is_some() || scroll_y > 6.0);
        for part in 0..3 {
            let Some(rx) = &iv.rx[part] else { continue };
            let res = match rx.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(_) => Err("the engine did not answer".into()),
            };
            iv.rx[part] = None;
            match res {
                Ok(Response::Inspection(ins)) => {
                    iv.error = None;
                    if part == 0 {
                        if frozen && iv.now.is_some() {
                            iv.pending_now = Some(ins);
                        } else {
                            iv.now = Some(ins);
                            iv.pending_now = None;
                        }
                    } else {
                        iv.deep = Some(ins);
                    }
                }
                Ok(Response::Alerts(v)) => iv.history = Some(v),
                Ok(Response::NeedAuth) => iv.error = Some("Control is locked.".into()),
                Ok(r) => iv.error = Some(format!("{r:?}")),
                Err(e) => iv.error = Some(e),
            }
        }
        // once the user stops reading / scrolls back to the top, catch up to the newest read
        if !frozen {
            if let Some(p) = iv.pending_now.take() {
                iv.now = Some(p);
            }
        }
        // keep it fresh: quickly while something is being read, slowly otherwise
        let (busy_now, busy_deep) = (iv.now.as_ref().map_or(true, |d| d.running), iv.deep.as_ref().is_some_and(|d| d.running));
        let slow = if iv.topic == "persistence" { 15 } else { 4 };
        let due = |i: usize, ms: u64| iv.asked[i].elapsed() > Duration::from_millis(ms);
        let (a, b, c) = (iv.page == 0 && due(0, if busy_now { 300 } else { slow * 1000 }), busy_deep && due(1, 300), iv.page == 2 && due(2, 5000));
        if a {
            self.ask_inspect(0, false);
        }
        if b {
            self.ask_inspect(1, false);
        }
        if c {
            self.ask_inspect(2, false);
        }
        if busy_now || busy_deep {
            self.ctx.request_repaint_after(Duration::from_millis(150));
        }
    }

    fn poll(&mut self) {
        let Some((_, rx)) = &self.busy else { return };
        let Ok(res) = rx.try_recv() else { return };
        let (job, _) = self.busy.take().unwrap();
        match (job, res) {
            (_, Err(e)) => self.msg = Some((e, true)),
            (_, Ok(Response::NeedAuth)) => {
                self.token = None;
                self.msg = Some(("Session ended. Unlock again.".into(), true));
            }
            (Job::Auth, Ok(Response::AuthOk { token, expires_in })) => {
                self.token = Some((token, Instant::now() + Duration::from_secs(expires_in)));
                self.pw.clear();
                self.msg = None;
            }
            (Job::Auth, Ok(Response::AuthDenied { fails, retry_after })) => {
                self.pw.clear();
                self.msg = Some((if retry_after > 0 { format!("Wrong. Control locked for {}.", fmt_secs(retry_after)) } else { format!("Wrong password (try {fails}). This was reported.") }, true));
            }
            (Job::Auth, Ok(Response::Locked { retry_after })) => self.msg = Some((format!("Locked. Try again in {}.", fmt_secs(retry_after)), true)),
            (Job::Set, Ok(Response::Ok)) => self.refresh(),
            (Job::Scan, Ok(Response::Ok)) => {
                self.scan_res.clear();
                self.refresh();
            }
            (Job::Test, Ok(Response::Ok)) => self.msg = Some(("Test alert sent. The red pop-up appears in a moment.".into(), false)),
            (Job::Verify, Ok(Response::LogReport { records, problems })) => {
                self.log_report = Some(if problems.is_empty() { format!("Log intact: {records} signed alerts, chain unbroken.") } else { format!("LOG PROBLEMS: {}", problems.join("; ")) })
            }
            (Job::Stop, Ok(Response::Ok)) => {
                self.token = None;
                self.msg = Some(("ANGEL stopped by its owner.".into(), false));
                self.refresh();
            }
            (Job::Stop, Ok(Response::AuthDenied { .. })) => {
                self.msg = Some(("ANGEL was not stopped.".into(), true));
            }
            (_, Ok(Response::Error(e))) => self.msg = Some((e, true)),
            (_, Ok(r)) => self.msg = Some((format!("{r:?}"), true)),
        }
    }
}

fn fmt_secs(s: u64) -> String {
    if s >= 3600 {
        format!("{} h {} min", s / 3600, s / 60 % 60)
    } else if s >= 60 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{s} s")
    }
}

fn fmt_every(ms: u64) -> String {
    if ms < 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else if ms % 1000 == 0 {
        format!("{} s", ms / 1000)
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

/// Gray uppercase caption above a group, like iOS.
fn caption(ui: &mut egui::Ui, t: &str) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(16.0);
        ui.label(RichText::new(t).size(12.0).color(GRAY));
    });
}

/// Gray note under a group.
fn footnote(ui: &mut egui::Ui, t: &str) {
    ui.horizontal(|ui| {
        ui.add_space(16.0);
        ui.add(egui::Label::new(RichText::new(t).size(11.5).color(GRAY)).wrap());
    });
}

/// White rounded group. Rows inside are separated with `sep`.
fn group(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(CARD).corner_radius(12.0).inner_margin(egui::Margin::symmetric(0, 4)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        add(ui)
    });
}

fn sep(ui: &mut egui::Ui, inset: f32) {
    let r = ui.available_rect_before_wrap();
    let y = r.top();
    ui.painter().hline((r.left() + inset)..=r.right(), y, Stroke::new(1.0, SEP));
    ui.add_space(1.0);
}

/// iOS switch: green when on.
/// A name with a switch on the right; true when it was switched.
fn switch_row(ui: &mut egui::Ui, name: &str, on: &mut bool) -> bool {
    ui.horizontal(|ui| {
        ui.set_min_height(44.0);
        ui.add_space(16.0);
        ui.label(RichText::new(name).size(15.0));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(14.0);
            ios_switch(ui, on, true).changed()
        })
        .inner
    })
    .inner
}

fn ios_switch(ui: &mut egui::Ui, on: &mut bool, enabled: bool) -> egui::Response {
    let size = Vec2::new(51.0, 31.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(resp.id, *on);
    let mut fill = theme::lerp(Color32::from_rgb(233, 233, 235), GREEN, t);
    if !enabled {
        fill = theme::lerp(fill, Color32::WHITE, 0.45);
    }
    let p = ui.painter();
    p.rect_filled(rect, 15.5, fill);
    let x = egui::lerp((rect.left() + 15.5)..=(rect.right() - 15.5), t);
    let c = egui::pos2(x, rect.center().y);
    p.circle_filled(c + Vec2::new(0.0, 1.5), 13.5, Color32::from_black_alpha(28));
    p.circle_filled(c, 13.5, Color32::WHITE);
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// iOS segmented control. Returns the new index when clicked.
fn segmented(ui: &mut egui::Ui, items: &[String], sel: usize, enabled: bool) -> Option<usize> {
    let w = ui.available_width();
    let h = 30.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let p = ui.painter().clone();
    p.rect_filled(rect, 9.0, Color32::from_rgb(232, 232, 237));
    let n = items.len() as f32;
    let cw = (w - 4.0) / n;
    let mut out = None;
    for (i, it) in items.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(rect.left() + 2.0 + cw * i as f32, rect.top() + 2.0), Vec2::new(cw, h - 4.0));
        let resp = ui.interact(r, ui.scope_id().with(("seg", it, i)), if enabled { Sense::click() } else { Sense::hover() });
        if i == sel {
            p.rect_filled(r.translate(Vec2::new(0.0, 1.0)), 7.0, Color32::from_black_alpha(14));
            p.rect_filled(r, 7.0, Color32::WHITE);
        } else if i + 1 != sel && i + 1 < items.len() {
            p.vline(r.right(), (r.top() + 7.0)..=(r.bottom() - 7.0), Stroke::new(1.0, GRAY2));
        }
        let col = if enabled { INK } else { GRAY };
        p.text(r.center(), egui::Align2::CENTER_CENTER, it, if i == sel { bold(12.5) } else { egui::FontId::proportional(12.5) }, col);
        if resp.hovered() && enabled {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.clicked() && i != sel {
            out = Some(i);
        }
    }
    out
}

/// Rounded coloured square with a white symbol (the iOS Settings icon).
fn badge(ui: &mut egui::Ui, glyph: &str, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
    ui.painter().rect_filled(r, 7.0, color);
    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph, icon(16.0), Color32::WHITE);
}

fn module_look(key: &str) -> (&'static str, Color32) {
    // Segoe Fluent Icons / MDL2 code points
    match key {
        "ports" => ("\u{E839}", Color32::from_rgb(255, 59, 48)),
        "remote_desktop" => ("\u{E7F4}", Color32::from_rgb(0, 122, 255)),
        "clipboard" => ("\u{E77F}", Color32::from_rgb(255, 149, 0)),
        "persistence" => ("\u{E72C}", Color32::from_rgb(175, 82, 222)),
        "accounts" => ("\u{E77B}", Color32::from_rgb(88, 86, 214)),
        "silent_exec" => ("\u{E756}", Color32::from_rgb(28, 28, 30)),
        "extensions" => ("\u{EA86}", Color32::from_rgb(52, 199, 89)),
        "wallet_files" => ("\u{E8C7}", Color32::from_rgb(255, 204, 0)),
        "tokens" => ("\u{E8D7}", Color32::from_rgb(255, 45, 85)),
        "dns_proxy" => ("\u{E774}", Color32::from_rgb(90, 200, 250)),
        "network" => ("\u{E968}", Color32::from_rgb(0, 150, 136)),
        "browser_debug" => ("\u{E785}", Color32::from_rgb(191, 90, 242)),
        "updates" => ("\u{E896}", Color32::from_rgb(0, 122, 255)),
        _ => ("\u{E83D}", GRAY),
    }
}

fn icon(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("icons".into()))
}

/// Watchers that have their own page (everything but the update checker).
fn has_inspector(m: &ModuleState) -> bool {
    m.built && m.key != "updates"
}

/// Full-width dark button (iOS filled).
fn big_button(ui: &mut egui::Ui, text: &str, fill: Color32) -> egui::Response {
    ui.add_sized([ui.available_width(), 44.0], egui::Button::new(RichText::new(text).font(bold(15.0)).color(Color32::WHITE)).fill(fill).corner_radius(12.0))
}

/// A tappable row with text (and a chevron).
fn link_row(ui: &mut egui::Ui, text: &str, color: Color32, chevron: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(r, 0.0, Color32::from_rgb(246, 246, 248));
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    ui.painter().text(Pos2::new(r.left() + 16.0, r.center().y), egui::Align2::LEFT_CENTER, text, egui::FontId::proportional(15.0), color);
    if chevron {
        ui.painter().text(Pos2::new(r.right() - 16.0, r.center().y), egui::Align2::RIGHT_CENTER, "›", egui::FontId::proportional(20.0), GRAY2);
    }
    resp
}

/// A rounded filter button.
fn chip(ui: &mut egui::Ui, text: &str, on: bool, color: Color32) -> bool {
    let (fg, bg) = if on { (Color32::WHITE, color) } else { (INK, CARD) };
    let r = ui.add(egui::Button::new(RichText::new(text).size(12.0).color(fg)).fill(bg).corner_radius(13.0).min_size(Vec2::new(0.0, 26.0)));
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.clicked()
}

fn small_link(ui: &mut egui::Ui, text: &str) -> bool {
    let r = ui.add(egui::Label::new(RichText::new(text).size(13.0).color(BLUE)).sense(Sense::click()));
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r.clicked()
}

/// A small gray label with its value underneath.
fn fact(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.label(RichText::new(k).size(10.5).color(GRAY));
    let code = matches!(k, "File" | "Command" | "Command line" | "Runs" | "Where" | "SHA-256" | "What it really says" | "Folder" | "Talks to" | "Connected to");
    let t = if code { RichText::new(v).monospace().size(11.5) } else { RichText::new(v).size(13.0) };
    ui.add(egui::Label::new(t.color(INK)).wrap());
    ui.add_space(3.0);
}

/// Text cut to one line with "…".
fn one_line(ui: &egui::Ui, text: &str, font: egui::FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.chars().take(300).map(|c| if c.is_control() { ' ' } else { c }).collect(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    ui.painter().layout_job(job)
}

/// What a deep scan of this watcher looks at (shown before the first one).
fn deep_about(topic: &str) -> &'static str {
    match topic {
        "ports" => "Every open port with the exact command line, who started the program, its file hash and age, plus programs calling out to ports backdoors use.",
        "remote_desktop" => "Everything on the Now page, plus portable copies of 38 remote-control programs hidden in Program Files, AppData, Downloads, Desktop and Temp.",
        "persistence" => "Judges every single thing that starts by itself: checks each file's signature, hash and age.",
        "silent_exec" => "Everything on the Now page, plus dangerous lines in every user's PowerShell history from before ANGEL was watching.",
        "tokens" => "Walks Temp, Downloads, Desktop, Documents, Public and ProgramData for stolen copies of browser, Discord, Telegram and Steam logins.",
        "wallet_files" => "Walks Temp, Downloads, Desktop, Documents, Public and ProgramData for stolen copies of crypto wallets.",
        "network" => "Every connection, your local network included, with the exact command line, who started the program and its file hash.",
        _ => "Reads this defense's whole area again, with file hashes, ages and command lines where there are any.",
    }
}

/// Label on the left, value on the right.
fn value_row(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.0), Sense::hover());
    ui.painter().text(Pos2::new(r.left() + 16.0, r.center().y), egui::Align2::LEFT_CENTER, label, egui::FontId::proportional(15.0), INK);
    ui.painter().text(Pos2::new(r.right() - 16.0, r.center().y), egui::Align2::RIGHT_CENTER, value, egui::FontId::proportional(15.0), color);
}

impl Panel {
    fn header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let top = ui.max_rect();
        // close button (top right)
        let close = Rect::from_center_size(Pos2::new(top.right() - 22.0, top.top() + 22.0), Vec2::splat(26.0));
        let cr = ui.interact(close, ui.scope_id().with("close"), Sense::click());
        ui.painter().circle_filled(close.center(), 13.0, if cr.hovered() { Color32::from_rgb(220, 220, 225) } else { Color32::from_rgb(229, 229, 234) });
        ui.painter().text(close.center(), egui::Align2::CENTER_CENTER, "×", egui::FontId::proportional(18.0), Color32::from_rgb(110, 110, 115));
        if cr.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        // drag the window by its header
        let head = Rect::from_min_max(top.min, Pos2::new(close.left() - 6.0, top.top() + 200.0));
        if ui.interact(head, ui.scope_id().with("drag"), Sense::drag()).drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        ui.add_space(4.0);
        ui.vertical_centered(|ui| {
            // the logo stands still
            let (slot, _) = ui.allocate_exact_size(Vec2::new(260.0, 150.0), Sense::hover());
            let img = Rect::from_center_size(slot.center(), Vec2::new(210.0, 121.0));
            ui.painter().image(self.logo.id(), img, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
            ui.add_space(-6.0);
            ui.label(RichText::new("ANGEL").font(bold(26.0)).color(INK));
            let (txt, c) = match &self.status {
                Some(Ok(s)) => (format!("Watching · up {} · {} alert{}", fmt_secs(s.uptime_secs), s.alerts_total, if s.alerts_total == 1 { "" } else { "s" }), GREEN),
                Some(Err(_)) => ("Engine not reachable".to_string(), RED),
                None => ("…".to_string(), GRAY),
            };
            ui.horizontal(|ui| {
                let tw = ui.fonts_mut(|f| f.layout_no_wrap(txt.clone(), egui::FontId::proportional(13.0), GRAY).size().x) + 14.0;
                ui.add_space(((ui.available_width() - tw) / 2.0).max(0.0));
                let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 4.0, c);
                ui.label(RichText::new(txt).size(13.0).color(GRAY));
            });
        });
        ui.add_space(4.0);
    }

    /// one password/key field inside a card group
    fn secret_field(ui: &mut egui::Ui, label: &str, hint: &str, val: &mut String) {
        let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::hover());
        ui.painter().text(Pos2::new(row.left() + 16.0, row.center().y), egui::Align2::LEFT_CENTER, label, egui::FontId::proportional(15.0), INK);
        let field = Rect::from_min_max(Pos2::new(row.left() + 150.0, row.center().y - 12.0), Pos2::new(row.right() - 16.0, row.center().y + 12.0));
        ui.put(field, egui::TextEdit::singleline(val).password(true).hint_text(RichText::new(hint).color(GRAY2).size(15.0)).frame(egui::Frame::NONE).margin(Vec2::ZERO).font(egui::FontId::proportional(15.0)).desired_width(field.width()));
    }

    /// No answer from the engine yet: say so, and never ask for a password that may not exist.
    fn waiting_for_engine(&self, ui: &mut egui::Ui) {
        caption(ui, "ONE MOMENT");
        let down = matches!(self.status, Some(Err(_)));
        group(ui, |ui| {
            value_row(ui, "Protection", if down { "Not answering" } else { "Starting…" }, if down { RED } else { GRAY });
        });
        footnote(
            ui,
            if down {
                "ANGEL's guard is not answering yet. It normally comes back by itself within a minute, and this page opens on its own. If it does not, restart the PC or run the ANGEL setup again."
            } else {
                "Connecting to ANGEL's guard. This page opens on its own."
            },
        );
    }

    fn unlock(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let busy = self.busy.is_some();
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        caption(ui, "OWNER UNLOCK");
        group(ui, |ui| {
            Self::secret_field(ui, "Password", "your ANGEL password", &mut self.pw);
        });
        footnote(ui, "Your password opens ANGEL and controls everything. Every wrong try is reported, and repeated wrong tries lock control for longer each time.");
        ui.add_space(12.0);
        let ready = !self.pw.is_empty();
        let b = big_button(ui, if busy { "Checking…" } else { "Unlock" }, if ready { DARK } else { GRAY2 });
        if (b.clicked() || enter) && !busy && ready {
            self.send(Job::Auth, Request::Auth { password: self.pw.clone() }, ctx);
        }
    }

    fn module_row(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, m: &ModuleState, tok: &str, last: bool) {
        let (glyph, color) = module_look(&m.key);
        let row = ui.horizontal(|ui| {
            ui.set_min_height(56.0);
            ui.add_space(14.0);
            badge(ui, glyph, if m.built { color } else { GRAY2 });
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.add_space(9.0);
                ui.label(RichText::new(&m.label).size(15.0).color(INK));
                let sub = if !m.built {
                    "Coming in a later version".to_string()
                } else if !m.on {
                    "Off".to_string()
                } else {
                    match m.every_ms {
                        None if m.key == "clipboard" => "Always on · checks every copy".to_string(),
                        None => "Live · Windows tells ANGEL at once".to_string(),
                        Some(ms) => format!("{} · checks every {}", FREQ_NAMES[m.freq.min(2) as usize], fmt_every(ms)),
                    }
                };
                ui.label(RichText::new(sub).size(12.0).color(GRAY));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(14.0);
                let mut on = m.on && m.built;
                if ios_switch(ui, &mut on, self.busy.is_none() && m.built).changed() {
                    self.send(Job::Set, Request::SetModule { token: tok.to_string(), module: m.key.clone(), on }, ctx);
                }
                if has_inspector(m) {
                    ui.add_space(6.0);
                    ui.label(RichText::new("›").size(20.0).color(GRAY2));
                }
            });
        });
        if has_inspector(m) {
            let r = row.response.rect;
            let rr = ui.interact(Rect::from_min_max(r.min, Pos2::new(r.right() - 72.0, r.bottom())), ui.scope_id().with(("row", &m.key)), Sense::click());
            if rr.hovered() {
                ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if rr.clicked() {
                self.open_inspect(&m.key);
            }
        }
        if !last {
            sep(ui, 60.0);
        }
    }

    fn status_group(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tok: String) {
        let st = match &self.status {
            Some(Ok(s)) => Some(s.clone()),
            _ => None,
        };
        let left = self.token.as_ref().map(|t| t.1.saturating_duration_since(Instant::now()).as_secs()).unwrap_or(0);

        caption(ui, "STATUS");
        group(ui, |ui| {
            let (prot, pc) = match &st {
                Some(_) => ("Watching", GREEN),
                None => ("Not reachable", RED),
            };
            value_row(ui, "Protection", prot, pc);
            sep(ui, 16.0);
            if let Some(s) = &st {
                value_row(ui, "Memory", &format!("{:.0} MB", s.mem_mb), GRAY);
                sep(ui, 16.0);
                value_row(ui, "CPU", &self.cpu_pct.map(|p| format!("{p:.1} %")).unwrap_or_else(|| "measuring…".into()), GRAY);
                sep(ui, 16.0);
                value_row(ui, "Alerts so far", &s.alerts_total.to_string(), GRAY);
                sep(ui, 16.0);
            }
            ui.horizontal(|ui| {
                ui.set_min_height(44.0);
                ui.add_space(16.0);
                ui.label(RichText::new(format!("Owner session · {}:{:02} left", left / 60, left % 60)).size(15.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(16.0);
                    let r = ui.add(egui::Label::new(RichText::new("Lock").size(15.0).color(BLUE)).sense(Sense::click()));
                    if r.hovered() {
                        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if r.clicked() {
                        let (ctl, req) = (self.ctl.clone(), Request::Logout { token: tok.clone() });
                        std::thread::spawn(move || {
                            let _ = pipe::request(&ctl, &req);
                        });
                        self.token = None;
                    }
                });
            });
        });

    }

    /// A slim strip at the very TOP of the app whenever a newer version exists — the trusted, in-app
    /// place to update. ANGEL never shows updates as a desktop pop-up (those are what fake-update
    /// malware imitates): the version, an "Update now" button and the live download all live here.
    fn update_banner(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(u) = self.status.as_ref().and_then(|r| r.as_ref().ok()).and_then(|s| s.update.clone()) else {
            return;
        };
        use angel_core::proto::UpdatePhase::*;
        // A dismissed proposal stays hidden until a newer version or a restart: it is a SUGGESTION,
        // never forced. The app works normally whether you update or not.
        if matches!(u.phase, Available) && self.dismissed_update.as_deref() == Some(u.latest.as_str()) {
            return;
        }
        let tok = self.token().unwrap_or_else(|| "open".into());
        let fill = match u.phase {
            Ready => Color32::from_rgb(236, 249, 240),
            Failed => Color32::from_rgb(255, 240, 238),
            _ => Color32::from_rgb(238, 243, 251),
        };
        egui::Frame::new().fill(fill).inner_margin(egui::Margin { left: 16, right: 8, top: 0, bottom: 0 }).show(ui, |ui| {
            // FIXED-height strip (never grows to fill the window): text left, Update + dismiss on the right.
            let (txt, col) = match u.phase {
                Available => (format!("ANGEL {} is available", u.latest), INK),
                Downloading => (format!("Updating… {}%", u.pct), INK),
                Verifying => ("Checking the update…".to_string(), INK),
                Ready => (format!("ANGEL {} ready — restarting…", u.latest), GREEN),
                Failed => ("Couldn't update — tap Retry".to_string(), RED),
            };
            let act = match u.phase {
                Available => Some("Update"),
                Failed => Some("Retry"),
                _ => None,
            };
            let has_dismiss = matches!(u.phase, Available | Failed);
            // Reserve a fixed zone on the right for the button + dismiss, so the message can NEVER
            // collide with them — it simply truncates with an ellipsis if there is no room.
            let reserved = if has_dismiss { 120.0 } else if act.is_some() { 90.0 } else { 0.0 };
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 40.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let label_w = (ui.available_width() - reserved).max(40.0);
                ui.allocate_ui_with_layout(Vec2::new(label_w, 40.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let lbl = ui.add(egui::Label::new(RichText::new(txt).font(egui::FontId::proportional(15.0)).color(col)).truncate());
                    if matches!(u.phase, Failed) {
                        if let Some(e) = u.error.clone() {
                            lbl.on_hover_text(e);
                        }
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if has_dismiss {
                        let x = ui.add_sized([26.0, 26.0], egui::Button::new(RichText::new("×").size(18.0).color(Color32::from_rgb(120, 120, 125))).fill(Color32::TRANSPARENT).corner_radius(6.0)).on_hover_text("Not now");
                        if x.clicked() {
                            self.dismissed_update = Some(u.latest.clone());
                        }
                    }
                    if let Some(label) = act {
                        let b = ui.add_sized([78.0, 30.0], egui::Button::new(RichText::new(label).font(bold(14.0)).color(Color32::WHITE)).fill(BLUE).corner_radius(8.0));
                        if b.clicked() && self.busy.is_none() {
                            self.send(Job::Set, Request::StartInstall { token: tok.clone() }, ctx);
                        }
                    }
                });
            });
            if matches!(u.phase, Downloading | Verifying) {
                let frac = if matches!(u.phase, Verifying) { 1.0 } else { (u.pct as f32 / 100.0).clamp(0.0, 1.0) };
                let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 3.0), Sense::hover());
                ui.painter().rect_filled(r, 1.5, Color32::from_rgb(206, 222, 247));
                let mut fr = r;
                fr.set_width(r.width() * frac);
                ui.painter().rect_filled(fr, 1.5, BLUE);
            }
        });
    }

    /// Alerts that wait to be seen: always one click away, also while the pop-up is minimised.
    fn waiting_bar(&mut self, ui: &mut egui::Ui) {
        self.read_waiting();
        if self.waiting == 0 {
            return;
        }
        ui.add_space(8.0);
        group(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_min_height(56.0);
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.add_space(9.0);
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new(format!("{} new alert{} waiting", self.waiting, if self.waiting == 1 { "" } else { "s" })).font(bold(15.0)));
                    ui.label(RichText::new(if self.prefs.minimized { "The pop-up is minimized: silent, still counting" } else { "In the pop-up on your screen" }).size(12.0).color(GRAY));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(12.0);
                    let b = ui.add_sized([72.0, 30.0], egui::Button::new(RichText::new("Show").font(bold(14.0)).color(Color32::WHITE)).fill(BLUE).corner_radius(8.0));
                    if b.clicked() {
                        self.set_prefs(|p| p.minimized = false);
                        crate::spawn_self("popup", &self.args);
                    }
                });
            });
        });
    }

    fn read_waiting(&mut self) {
        if self.waiting_at.elapsed() > Duration::from_secs(1) {
            self.waiting_at = Instant::now();
            self.waiting = crate::spool::count(&self.args.spool);
            self.prefs = crate::prefs::Prefs::load();
        }
    }

    fn set_prefs(&mut self, change: impl FnOnce(&mut crate::prefs::Prefs)) {
        self.prefs = crate::prefs::Prefs::load();
        change(&mut self.prefs);
        self.prefs.save();
    }

    fn popup_settings(&mut self, ui: &mut egui::Ui) {
        self.read_waiting();
        caption(ui, "ALERT POP-UP");
        let (mut big, mut sound) = (!self.prefs.minimized, self.prefs.sound);
        group(ui, |ui| {
            if switch_row(ui, "Big pop-up on screen", &mut big) {
                self.set_prefs(|p| p.minimized = !big);
                crate::spawn_self("popup", &self.args);
            }
            sep(ui, 16.0);
            if switch_row(ui, "Alert sound", &mut sound) {
                self.set_prefs(|p| p.sound = sound);
            }
        });
        footnote(ui, "Off = the pop-up shrinks to a small ANGEL chip that counts new alerts without a sound. Click the chip to open them again. ANGEL keeps watching either way.");
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tok: String) {
        let st = match &self.status {
            Some(Ok(s)) => Some(s.clone()),
            _ => None,
        };
        caption(ui, "WHAT ANGEL WATCHES");
        let mods: Vec<ModuleState> = st.as_ref().map(|s| s.modules.clone()).unwrap_or_default();
        let (live, later): (Vec<_>, Vec<_>) = mods.into_iter().partition(|m| m.built);
        group(ui, |ui| {
            let n = live.len();
            for (i, m) in live.iter().enumerate() {
                self.module_row(ui, ctx, m, &tok, i + 1 == n);
            }
        });
        footnote(ui, "Tap a defense to open it: what is there right now, a deep scan of just that, its history, and how often it looks. The switch turns it off.");
        if !later.is_empty() {
            caption(ui, "COMING NEXT");
            group(ui, |ui| {
                let n = later.len();
                for (i, m) in later.iter().enumerate() {
                    self.module_row(ui, ctx, m, &tok, i + 1 == n);
                }
            });
        }

        self.popup_settings(ui);
        caption(ui, "SCAN LOAD");
        let load = st.as_ref().map(|s| s.load).unwrap_or(1).min(2) as usize;
        group(ui, |ui| {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
                let items: Vec<String> = LOAD_NAMES.iter().map(|s| s.to_string()).collect();
                if let Some(i) = segmented(ui, &items, load, self.busy.is_none()) {
                    self.send(Job::Set, Request::SetLoad { token: tok.clone(), level: i as u8 }, ctx);
                }
            });
        });
        footnote(
            ui,
            match load {
                0 => "Light: checks run only when the PC has nothing else to do. Lowest impact, alerts can come a little later when the PC is busy.",
                2 => "Full: checks run at normal priority, even while you game or render. Fastest alerts.",
                _ => "Balanced: checks run just below your programs, so they never slow you down. Recommended.",
            },
        );

        caption(ui, "SOFTWARE UPDATE");
        let up = st.as_ref().and_then(|s| s.update.clone());
        let checking = st.as_ref().map(|s| s.checking).unwrap_or(false);
        let checked = st.as_ref().and_then(|s| s.checked_secs);
        let ver = st.as_ref().map(|s| s.version.clone()).unwrap_or_default();
        group(ui, |ui| {
            value_row(ui, "This ANGEL", &format!("v{ver}"), GRAY);
            sep(ui, 16.0);
            if link_row(ui, if checking { "Checking…" } else { "Check for update" }, BLUE, false).clicked() && self.busy.is_none() && !checking {
                self.send(Job::Set, Request::CheckUpdate { token: tok.clone() }, ctx);
            }
            let (msg, col) = if checking {
                ("Looking for a newer version…".to_string(), GRAY)
            } else if let Some(u) = &up {
                (format!("ANGEL {} is available — use the bar at the top to install.", u.latest), BLUE)
            } else if checked.is_some() {
                (format!("You're on the latest version (v{ver})."), GREEN)
            } else {
                (String::new(), GRAY)
            };
            if !msg.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_space(16.0);
                    ui.label(RichText::new(msg).size(13.0).color(col));
                });
                ui.add_space(8.0);
            }
        });
        footnote(ui, "ANGEL only tells you about updates — it never installs them by itself. You press Update now.");

        caption(ui, "TOOLS");
        group(ui, |ui| {
            if link_row(ui, "Send a test alert", BLUE, true).clicked() && self.busy.is_none() {
                self.send(Job::Test, Request::TestAlert { token: tok.clone() }, ctx);
            }
            sep(ui, 16.0);
            let checking = matches!(&self.busy, Some((Job::Verify, _)));
            if link_row(ui, if checking { "Checking the alert log…" } else { "Check the alert log" }, BLUE, true).clicked() && self.busy.is_none() {
                self.log_report = None;
                self.send(Job::Verify, Request::VerifyLog { token: tok.clone() }, ctx);
            }
            // the result shows right here under the button, not buried at the bottom of the page
            if let Some(r) = &self.log_report {
                ui.add_space(6.0);
                let bad = r.starts_with("LOG PROBLEMS");
                ui.label(RichText::new(r).size(13.0).color(if bad { RED } else { GREEN }));
            }
            sep(ui, 16.0);
            if link_row(ui, "Stop ANGEL", RED, false).on_hover_text("Owner stop: not reported as an attack. The watchdog will not restart it.").clicked() {
                self.confirm_stop = !self.confirm_stop;
            }
        });
        if self.confirm_stop {
            footnote(ui, "This stops your guard until you start it again.");
            ui.add_space(8.0);
            if big_button(ui, "Stop ANGEL now", RED).clicked() && self.busy.is_none() {
                self.send(Job::Stop, Request::Shutdown { token: tok.clone(), uninstall: false, recovery_key: String::new() }, ctx);
                self.confirm_stop = false;
            }
        }
    }
}

impl eframe::App for Panel {
    /// UI test build only: one line of the test file per frame ("move x y", "down x y", "up x y",
    /// "wheel n", "text abc"); the real mouse is ignored so a test always does the same thing.
    #[cfg(feature = "uitest")]
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        static LINES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(vec![]);
        ctx.request_repaint_after(Duration::from_millis(30));
        raw.events.clear();
        let Ok(file) = std::env::var("ANGEL_UITEST") else { return };
        let mut q = LINES.lock().unwrap();
        if q.is_empty() {
            if let Ok(t) = std::fs::read_to_string(&file) {
                let _ = std::fs::remove_file(&file);
                *q = t.lines().rev().map(str::to_string).collect();
            }
        }
        let Some(l) = q.pop() else { return };
        let (cmd, rest) = l.split_once(' ').unwrap_or((&l, ""));
        let n: Vec<f32> = rest.split(' ').filter_map(|v| v.parse().ok()).collect();
        let press = |pressed| egui::Event::PointerButton { pos: Pos2::new(n[0], n[1]), button: egui::PointerButton::Primary, pressed, modifiers: Default::default() };
        raw.events.push(match cmd {
            "move" => egui::Event::PointerMoved(Pos2::new(n[0], n[1])),
            "down" => press(true),
            "up" => press(false),
            "wheel" => egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: Vec2::new(0.0, n[0]), phase: egui::TouchPhase::Move, modifiers: Default::default(), source: egui::MouseWheelSource::Wheel },
            _ => egui::Event::Text(rest.to_string()),
        });
    }

    fn clear_color(&self, _v: &egui::Visuals) -> [f32; 4] {
        BG.to_normalized_gamma_f32()
    }

    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &root.ctx().clone();
        self.poll();
        self.take_inspect();
        // test build only (--open): no gate at all - hold a dummy token so the app is always open.
        if self.no_gate {
            // far-future expiry: token() filters out any token whose expiry is <= now, so "now" would
            // read back as already expired and drop straight to the unlock screen.
            if self.token.is_none() {
                self.token = Some(("open".into(), Instant::now() + Duration::from_secs(10 * 365 * 24 * 3600)));
            }
        } else if self.token.is_none() && !self.tried_auto && self.busy.is_none() {
            // test build only (--password): unlock automatically so it can be shown without typing.
            if let Some(pw) = self.auto_pw.clone() {
                self.tried_auto = true;
                self.send(Job::Auth, Request::Auth { password: pw }, ctx);
            }
        }
        self.take_status();
        // while a download/verify is live, poll faster so the progress bar moves smoothly
        let downloading = self
            .status
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .and_then(|s| s.update.as_ref())
            .map(|u| matches!(u.phase, angel_core::proto::UpdatePhase::Downloading | angel_core::proto::UpdatePhase::Verifying))
            .unwrap_or(false);
        let iv = if downloading { Duration::from_millis(400) } else { Duration::from_secs(3) };
        if self.last_status.elapsed() > iv && self.busy.is_none() {
            self.refresh();
        }
        if !self.no_gate {
            if let Some((_, until)) = &self.token {
                if *until <= Instant::now() {
                    self.token = None;
                    self.msg = Some(("Session ended after 5 minutes. Unlock again.".into(), false));
                }
            }
        }
        ctx.request_repaint_after(Duration::from_millis(if downloading { 300 } else if self.token.is_some() { 1000 } else { 3000 }));

        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(BG)).show(root, |ui| {
            if !self.styled {
                self.styled = theme::native_frame("ANGEL control", Color32::from_rgb(210, 210, 215)) && light_titlebar("ANGEL control");
            }
            let tok = self.token();
            if tok.is_none() || (self.tab == Tab::Home && self.detail.is_none() && self.inspect.is_none()) {
                self.header(ui, ctx);
            } else {
                self.small_header(ui, ctx);
            }
            if tok.is_some() {
                self.update_banner(ui, ctx);
            }
            if let Some(t) = &tok {
                self.fetch(t.clone());
            }
            if tok.is_some() {
                self.back_link(ui, ctx);
            }
            // the tab bar sits at the bottom; the page scrolls above it
            let full = ui.available_rect_before_wrap();
            let bar_h = if tok.is_some() { 64.0 } else { 0.0 };
            let body = Rect::from_min_max(full.min, Pos2::new(full.max.x, full.max.y - bar_h));
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(body));
            let outer = &mut *ui;
            let ui = &mut child;
            egui::ScrollArea::vertical().id_salt(("page", self.tab as u8, self.detail.is_some().then_some(self.opened.0), self.inspect.is_some().then_some(self.opened.1))).auto_shrink([false, false]).show_viewport(ui, |ui, viewport| {
                self.scroll_y = viewport.min.y; // how far this page is scrolled, to hold a live list still while it is read
                egui::Frame::new().inner_margin(egui::Margin { left: 18, right: 18, top: 0, bottom: 18 }).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    match tok.clone() {
                        // a password is asked ONLY when the engine itself says it has one. Before it has
                        // answered (first start, slow PC) or when it is down, nobody can unlock anything.
                        None if needs_password(&self.status) => self.unlock(ui, ctx),
                        None => self.waiting_for_engine(ui),
                        Some(t) => {
                            if let Some(a) = self.detail.clone() {
                                self.detail_page(ui, ctx, &a);
                            } else if self.inspect.is_some() {
                                self.inspect_page(ui, ctx, t);
                            } else {
                                match self.tab {
                                    Tab::Home => self.home_tab(ui, ctx, t),
                                    Tab::Alerts => self.alerts_tab(ui, ctx),
                                    Tab::Scan => self.scan_tab(ui, ctx, t),
                                    Tab::Settings => self.settings_tab(ui, ctx, t),
                                }
                            }
                        }
                    }
                    if let Some((m, err)) = &self.msg {
                        ui.add_space(10.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(m).size(13.0).color(if *err { RED } else { GREEN }));
                        });
                    }
                });
            });
            if tok.is_some() {
                let bar = Rect::from_min_max(Pos2::new(full.min.x, full.max.y - bar_h), full.max);
                self.tab_bar(outer, bar, ctx);
            }
        });
        let _ = CornerRadius::ZERO;
    }
}

/// The panel is light: turn the dark window frame that theme::native_frame sets back to light.
fn light_titlebar(title: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
    use windows::Win32::UI::WindowsAndMessaging::FindWindowW;
    let t: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
    let Ok(hwnd) = (unsafe { FindWindowW(PCWSTR::null(), PCWSTR(t.as_ptr())) }) else { return false };
    let dark: i32 = 0;
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, 4);
    }
    true
}

// ===================================================================== the ANGEL app pages

fn cat_look(a: &Alert) -> (&'static str, Color32) {
    let g = match a.category {
        Category::BackdoorPort => "\u{E839}",
        Category::RemoteDesktop => "\u{E7F4}",
        Category::ClipboardHijack => "\u{E77F}",
        Category::Persistence => "\u{E72C}",
        Category::HiddenAccount => "\u{E77B}",
        Category::SilentScript => "\u{E756}",
        Category::BrowserExtension => "\u{EA86}",
        Category::WalletFile => "\u{E8C7}",
        Category::TokenTheft => "\u{E8D7}",
        Category::DnsProxy => "\u{E774}",
        Category::NetworkCallout => "\u{E968}",
        Category::AgentTamper => "\u{EA18}",
        Category::SelfTest => "\u{E73E}",
        Category::SuspiciousFile => "\u{E8A5}",
        Category::UpdateAvailable => "\u{E896}",
    };
    let c = match a.severity {
        Severity::Critical => Color32::from_rgb(255, 59, 48),
        Severity::High => Color32::from_rgb(255, 149, 0),
        Severity::Medium => Color32::from_rgb(142, 142, 147),
    };
    (g, c)
}

fn sev_name(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
    }
}

/// "2026-12-18T01:10:36.123+01:00" -> ("18 Dec", "01:10:36.123")
fn when(t: &str) -> (String, String) {
    let date = t.get(0..10).unwrap_or("");
    let time = t.get(11..).unwrap_or("").split(['+', '-', 'Z']).next().unwrap_or("").to_string();
    (date.to_string(), time)
}

fn spinner(ui: &mut egui::Ui, size: f32, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let t = ui.input(|i| i.time) as f32;
    let c = r.center();
    for k in 0..12 {
        let a = k as f32 / 12.0 * std::f32::consts::TAU;
        let fade = ((k as f32 / 12.0 - t * 1.2).rem_euclid(1.0) * 255.0) as u8;
        let d = Vec2::new(a.cos(), a.sin());
        ui.painter().line_segment([c + d * size * 0.25, c + d * size * 0.45], Stroke::new(2.0, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), fade)));
    }
}

impl Panel {
    /// Ask the engine for alerts / scan results in the background, as often as the page needs.
    fn fetch(&mut self, tok: String) {
        let pull = |rx: &mut Option<mpsc::Receiver<Result<Response, String>>>, into: &mut Vec<Alert>| {
            if let Some(r) = rx {
                match r.try_recv() {
                    Ok(Ok(Response::Alerts(v))) => {
                        *into = v;
                        *rx = None;
                    }
                    Ok(_) | Err(mpsc::TryRecvError::Disconnected) => *rx = None,
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
        };
        pull(&mut self.alerts_rx, &mut self.alerts);
        let mut one = vec![];
        pull(&mut self.full_rx, &mut one);
        if let Some(a) = one.pop() {
            self.full = Some(a);
        }
        pull(&mut self.scan_rx, &mut self.scan_res);
        let scanning = matches!(&self.status, Some(Ok(s)) if s.scan.as_ref().is_some_and(|x| x.running));
        let ask = |ctl: &str, req: Request, ctx: &egui::Context| {
            let (tx, rx) = mpsc::channel();
            let (ctl, c) = (ctl.to_string(), ctx.clone());
            std::thread::spawn(move || {
                let _ = tx.send(pipe::request(&ctl, &req));
                c.request_repaint();
            });
            rx
        };
        if self.alerts_rx.is_none() && matches!(self.tab, Tab::Home | Tab::Alerts) && self.alerts_at.elapsed() > Duration::from_secs(2) {
            self.alerts_at = Instant::now();
            self.alerts_rx = Some(ask(&self.ctl, Request::History { token: tok.clone(), limit: 500 }, &self.ctx));
        }
        if self.scan_rx.is_none() && self.tab == Tab::Scan && self.scan_at.elapsed() > Duration::from_millis(if scanning { 700 } else { 3000 }) {
            self.scan_at = Instant::now();
            self.scan_rx = Some(ask(&self.ctl, Request::ScanResults { token: tok }, &self.ctx));
        }
        if scanning && self.last_status.elapsed() > Duration::from_millis(600) {
            self.refresh();
        }
    }

    /// "‹ Settings" / "‹ Back" stays above the scrolling page, so it can never be cut or scrolled away.
    fn back_link(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let words = match (&self.detail, &self.inspect) {
            (Some(_), _) => "‹ Back",
            (None, Some(_)) => "‹ Settings",
            _ => return,
        };
        ui.add_space(4.0);
        let back = ui
            .horizontal(|ui| {
                ui.add_space(18.0);
                ui.add(egui::Label::new(RichText::new(words).size(16.0).color(BLUE)).sense(Sense::click()))
            })
            .inner;
        ui.add_space(4.0);
        if back.hovered() {
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if back.clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.detail.take().is_none() {
                self.inspect = None;
            }
        }
    }

    fn small_header(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let top = ui.max_rect();
        let close = Rect::from_center_size(Pos2::new(top.right() - 22.0, top.top() + 26.0), Vec2::splat(26.0));
        let cr = ui.interact(close, ui.scope_id().with("close"), Sense::click());
        ui.painter().circle_filled(close.center(), 13.0, if cr.hovered() { Color32::from_rgb(220, 220, 225) } else { Color32::from_rgb(229, 229, 234) });
        ui.painter().text(close.center(), egui::Align2::CENTER_CENTER, "×", egui::FontId::proportional(18.0), Color32::from_rgb(110, 110, 115));
        if cr.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        let head = Rect::from_min_max(top.min, Pos2::new(close.left() - 6.0, top.top() + 88.0));
        if ui.interact(head, ui.scope_id().with("drag"), Sense::drag()).drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        // small pages: just the winged ANGEL eye, standing still, centred. No page-name text.
        let (slot, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 96.0), Sense::hover());
        let lr = Rect::from_center_size(slot.center(), Vec2::splat(94.0));
        ui.painter().image(self.eye.id(), lr, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui, bar: Rect, ctx: &egui::Context) {
        let p = ui.painter().clone();
        p.rect_filled(bar, 0.0, Color32::from_rgb(249, 249, 251));
        p.hline(bar.x_range(), bar.top(), Stroke::new(1.0, SEP));
        let tabs = [(Tab::Home, "\u{E80F}", "Home"), (Tab::Alerts, "\u{EA8F}", "Alerts"), (Tab::Scan, "\u{E721}", "Scan"), (Tab::Settings, "\u{E713}", "Settings")];
        let w = bar.width() / tabs.len() as f32;
        let crit = self.alerts.iter().filter(|a| a.severity == Severity::Critical).count();
        for (i, (tab, glyph, name)) in tabs.iter().enumerate() {
            let r = Rect::from_min_size(Pos2::new(bar.left() + w * i as f32, bar.top()), Vec2::new(w, bar.height()));
            let resp = ui.interact(r, ui.scope_id().with(("tab", i)), Sense::click());
            let on = self.tab == *tab && self.detail.is_none();
            let col = if on { BLUE } else { GRAY };
            p.text(Pos2::new(r.center().x, r.top() + 22.0), egui::Align2::CENTER_CENTER, *glyph, icon(20.0), col);
            p.text(Pos2::new(r.center().x, r.top() + 46.0), egui::Align2::CENTER_CENTER, *name, egui::FontId::proportional(11.0), col);
            if *tab == Tab::Alerts && crit > 0 {
                let c = Pos2::new(r.center().x + 14.0, r.top() + 12.0);
                let s = if crit > 99 { "99+".to_string() } else { crit.to_string() };
                p.circle_filled(c, 9.0, RED);
                p.text(c, egui::Align2::CENTER_CENTER, s, bold(10.0), Color32::WHITE);
            }
            if resp.hovered() {
                ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                self.tab = *tab;
                self.detail = None;
                self.inspect = None;
                self.alerts_at = Instant::now() - Duration::from_secs(60);
                self.scan_at = Instant::now() - Duration::from_secs(60);
            }
        }
    }

    /// Open an alert's page and ask the engine for its evidence (the lists come without it).
    fn open_alert(&mut self, a: &Alert) {
        self.opened.0 += 1;
        self.detail = Some(a.clone());
        (self.full, self.full_rx, self.copied_at) = (None, None, None);
        let Some(token) = self.token().filter(|_| a.seq > 0) else { return };
        let (tx, rx) = mpsc::channel();
        let (ctl, c, seq) = (self.ctl.clone(), self.ctx.clone(), a.seq);
        std::thread::spawn(move || {
            let _ = tx.send(pipe::request(&ctl, &Request::AlertDetail { token, seq }));
            c.request_repaint();
        });
        self.full_rx = Some(rx);
    }

    /// One alert in a list; clicking opens its page.
    fn alert_row(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, a: &Alert, last: bool) {
        let (glyph, color) = cat_look(a);
        let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 58.0), Sense::click());
        if resp.hovered() {
            ui.painter().rect_filled(r, 0.0, Color32::from_rgb(246, 246, 248));
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let b = Rect::from_center_size(Pos2::new(r.left() + 29.0, r.center().y), Vec2::splat(30.0));
        ui.painter().rect_filled(b, 7.0, color);
        ui.painter().text(b.center(), egui::Align2::CENTER_CENTER, glyph, icon(16.0), Color32::WHITE);
        let tw = r.width() - 60.0 - 30.0;
        let head = ui.painter().layout(a.headline.clone(), egui::FontId::proportional(14.5), INK, f32::INFINITY);
        let mut text = a.headline.clone();
        if head.size().x > tw {
            while !text.is_empty() && ui.painter().layout_no_wrap(format!("{text}…"), egui::FontId::proportional(14.5), INK).size().x > tw {
                text.pop();
            }
            text.push('…');
        }
        ui.painter().text(Pos2::new(r.left() + 56.0, r.top() + 19.0), egui::Align2::LEFT_CENTER, text, egui::FontId::proportional(14.5), INK);
        let (d, t) = when(&a.time);
        ui.painter().text(Pos2::new(r.left() + 56.0, r.top() + 39.0), egui::Align2::LEFT_CENTER, format!("{} · {d} {t}", a.category.title()), egui::FontId::proportional(11.5), GRAY);
        ui.painter().text(Pos2::new(r.right() - 14.0, r.center().y), egui::Align2::RIGHT_CENTER, "›", egui::FontId::proportional(20.0), GRAY2);
        if resp.clicked() {
            self.open_alert(a);
        }
        if !last {
            sep(ui, 56.0);
        }
    }

    fn home_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tok: String) {
        self.waiting_bar(ui);
        self.status_group(ui, ctx, tok.clone());
        caption(ui, "SCAN");
        let scan = match &self.status {
            Some(Ok(s)) => s.scan.clone(),
            _ => None,
        };
        let running = scan.as_ref().is_some_and(|s| s.running);
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 8.0) / 2.0;
            ui.allocate_ui(Vec2::new(w, 44.0), |ui| {
                if big_button(ui, "Quick scan", if running { GRAY2 } else { DARK }).clicked() && !running && self.busy.is_none() {
                    self.send(Job::Scan, Request::Scan { token: tok.clone(), deep: false }, ctx);
                    self.tab = Tab::Scan;
                }
            });
            ui.allocate_ui(Vec2::new(w, 44.0), |ui| {
                if big_button(ui, "Deep scan", if running { GRAY2 } else { Color32::from_rgb(88, 86, 214) }).clicked() && !running && self.busy.is_none() {
                    self.send(Job::Scan, Request::Scan { token: tok.clone(), deep: true }, ctx);
                    self.tab = Tab::Scan;
                }
            });
        });
        if let Some(s) = &scan {
            footnote(ui, &if s.running {
                format!("{} running: {} checked, {} found. Open the Scan tab to watch it.", if s.deep { "Deep scan" } else { "Quick scan" }, s.checked, s.found)
            } else {
                format!("Last {} ({}): {} checked, {} found, {:.1} s.", if s.deep { "deep scan" } else { "quick scan" }, s.started, s.checked, s.found, s.took_ms as f64 / 1000.0)
            });
        } else {
            footnote(ui, "Quick scan: autostarts, running programs and the folders malware drops into (seconds). Deep scan: every file on your drives (minutes).");
        }
        caption(ui, "LATEST ALERTS");
        let latest: Vec<Alert> = self.alerts.iter().take(5).cloned().collect();
        group(ui, |ui| {
            if latest.is_empty() {
                value_row(ui, "Nothing found", "All quiet", GREEN);
            }
            let n = latest.len();
            for (i, a) in latest.iter().enumerate() {
                self.alert_row(ui, ctx, a, i + 1 == n);
            }
        });
        if !self.alerts.is_empty() {
            ui.add_space(6.0);
            if link_row(ui, "See all alerts", BLUE, true).clicked() {
                self.tab = Tab::Alerts;
            }
        }
    }

    fn alerts_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(6.0);
        let items: Vec<String> = ["All", "Critical", "Scan finds"].iter().map(|s| s.to_string()).collect();
        if let Some(i) = segmented(ui, &items, self.filter, true) {
            self.filter = i;
        }
        self.waiting_bar(ui);
        let list: Vec<Alert> = self
            .alerts
            .iter()
            .filter(|a| match self.filter {
                1 => a.severity == Severity::Critical,
                2 => a.category == Category::SuspiciousFile,
                _ => true,
            })
            .cloned()
            .collect();
        caption(ui, &format!("{} ALERT{} · NEWEST FIRST", list.len(), if list.len() == 1 { "" } else { "S" }));
        group(ui, |ui| {
            if list.is_empty() {
                value_row(ui, "Nothing here", "", GRAY);
            }
            let n = list.len();
            for (i, a) in list.iter().enumerate() {
                self.alert_row(ui, ctx, a, i + 1 == n);
            }
        });
        footnote(ui, "Every alert is kept in ANGEL's signed log. ANGEL only tells you: it never deletes, blocks or quarantines anything.");
    }

    fn scan_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tok: String) {
        let scan = match &self.status {
            Some(Ok(s)) => s.scan.clone(),
            _ => None,
        };
        let running = scan.as_ref().is_some_and(|s| s.running);
        if running {
            let s = scan.clone().unwrap();
            caption(ui, if s.deep { "DEEP SCAN RUNNING" } else { "QUICK SCAN RUNNING" });
            group(ui, |ui| {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 12)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        spinner(ui, 34.0, BLUE);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&s.phase).font(bold(16.0)).color(INK));
                            ui.label(RichText::new(format!("{} checked · {} found · {:.1} s", s.checked, s.found, s.took_ms as f64 / 1000.0)).size(13.0).color(GRAY));
                        });
                    });
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(&s.now).monospace().size(11.0).color(GRAY)).truncate());
                });
                sep(ui, 16.0);
                if link_row(ui, "Stop scan", RED, false).clicked() {
                    let (ctl, req) = (self.ctl.clone(), Request::ScanStop { token: tok.clone() });
                    std::thread::spawn(move || {
                        let _ = pipe::request(&ctl, &req);
                    });
                }
            });
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            caption(ui, "START A SCAN");
            group(ui, |ui| {
                for (deep, name, about, col) in [
                    (false, "Quick scan", "Autostarts, running programs, Startup / Temp / Downloads / Desktop. Seconds.", DARK),
                    (true, "Deep scan", "Every file on every drive, every program's signature checked, full power. Minutes.", Color32::from_rgb(88, 86, 214)),
                ] {
                    let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 62.0), Sense::click());
                    if resp.hovered() {
                        ui.painter().rect_filled(r, 0.0, Color32::from_rgb(246, 246, 248));
                        ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    let b = Rect::from_center_size(Pos2::new(r.left() + 29.0, r.center().y), Vec2::splat(30.0));
                    ui.painter().rect_filled(b, 7.0, col);
                    ui.painter().text(b.center(), egui::Align2::CENTER_CENTER, if deep { "\u{E9F9}" } else { "\u{E721}" }, icon(16.0), Color32::WHITE);
                    ui.painter().text(Pos2::new(r.left() + 56.0, r.top() + 20.0), egui::Align2::LEFT_CENTER, name, bold(15.0), INK);
                    let g = ui.painter().layout(about.to_string(), egui::FontId::proportional(11.5), GRAY, r.width() - 90.0);
                    ui.painter().galley(Pos2::new(r.left() + 56.0, r.top() + 31.0), g, GRAY);
                    ui.painter().text(Pos2::new(r.right() - 14.0, r.center().y), egui::Align2::RIGHT_CENTER, "›", egui::FontId::proportional(20.0), GRAY2);
                    if resp.clicked() && self.busy.is_none() {
                        self.send(Job::Scan, Request::Scan { token: tok.clone(), deep }, ctx);
                    }
                    if !deep {
                        sep(ui, 56.0);
                    }
                }
            });
            if let Some(s) = &scan {
                footnote(ui, &format!("Last {} ({}): {}. {} checked, {} found in {:.1} s.", if s.deep { "deep scan" } else { "quick scan" }, s.started, s.phase.to_lowercase(), s.checked, s.found, s.took_ms as f64 / 1000.0));
            }
        }
        caption(ui, &format!("FOUND ({})", self.scan_res.len()));
        let res = self.scan_res.clone();
        group(ui, |ui| {
            if res.is_empty() {
                value_row(ui, if running { "Looking…" } else { "Nothing suspicious" }, "", if running { GRAY } else { GREEN });
            }
            let n = res.len();
            for (i, a) in res.iter().enumerate() {
                self.alert_row(ui, ctx, a, i + 1 == n);
            }
        });
        footnote(ui, "ANGEL only shows what it found. Nothing is deleted, moved or quarantined: open the folder and decide yourself.");
    }

    /// One watcher's page: speed, then Now / Deep scan / History, each with search and filters.
    fn inspect_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tok: String) {
        let Some(mut iv) = self.inspect.take() else { return };
        let module = match &self.status {
            Some(Ok(s)) => s.modules.iter().find(|m| m.key == iv.topic).cloned(),
            _ => None,
        };
        let mut start_deep = false;

        // title
        ui.add_space(6.0);
        let (glyph, color) = module_look(&iv.topic);
        ui.horizontal(|ui| {
            badge(ui, glyph, color);
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(module.as_ref().map(|m| m.label.clone()).unwrap_or_else(|| iv.topic.clone())).font(bold(18.0)).color(INK));
                let about = module.as_ref().map(|m| if m.on { m.about.clone() } else { "This defense is switched OFF".into() }).unwrap_or_default();
                ui.add(egui::Label::new(RichText::new(about).size(12.0).color(if module.as_ref().is_some_and(|m| !m.on) { RED } else { GRAY })).wrap());
            });
        });
        // how often it checks
        if let Some(m) = module.as_ref().filter(|m| m.on) {
            if let Some(ms) = m.every_ms {
                caption(ui, "HOW OFTEN IT CHECKS");
                let base = ms as f64 / match m.freq { 0 => 0.5, 2 => 3.0, _ => 1.0 };
                let items: Vec<String> = [0.5, 1.0, 3.0].iter().enumerate().map(|(i, f)| format!("{} · {}", FREQ_NAMES[i], fmt_every((base * f) as u64))).collect();
                if let Some(i) = segmented(ui, &items, m.freq.min(2) as usize, self.busy.is_none()) {
                    self.send(Job::Set, Request::SetFreq { token: tok, module: m.key.clone(), level: i as u8 }, ctx);
                }
            }
        }
        ui.add_space(12.0);
        let hist_n = iv.history.as_ref().map(|h| h.len()).unwrap_or(0);
        let tabs = ["Now".to_string(), "Deep scan".to_string(), if hist_n > 0 { format!("History ({hist_n})") } else { "History".into() }];
        if let Some(i) = segmented(ui, &tabs, iv.page, true) {
            iv.page = i;
            iv.group = None;
            iv.open = None;
            iv.show = ROWS;
        }
        ui.add_space(8.0);

        let page = match iv.page {
            0 => iv.now.clone(),
            1 => iv.deep.clone(),
            _ => None,
        };
        if iv.page == 1 {
            let running = page.as_ref().is_some_and(|d| d.running);
            if running {
                let now = page.as_ref().map(|d| d.now.clone()).unwrap_or_default();
                group(ui, |ui| {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            spinner(ui, 26.0, BLUE);
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Deep scan running").font(bold(14.0)).color(INK));
                                ui.add(egui::Label::new(RichText::new(now).size(11.0).color(GRAY)).truncate());
                            });
                        });
                    });
                });
            } else if big_button(ui, if page.as_ref().is_some_and(|d| !d.taken.is_empty()) { "Scan again" } else { "Start deep scan" }, Color32::from_rgb(88, 86, 214)).clicked() {
                start_deep = true;
            }
            ui.add_space(6.0);
        }

        // search + filters
        let mut typed = false;
        egui::Frame::new().fill(CARD).corner_radius(10.0).inner_margin(egui::Margin::symmetric(12, 8)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("\u{E721}").font(icon(13.0)).color(GRAY));
                let r = ui.add(egui::TextEdit::singleline(&mut iv.search).hint_text(RichText::new("Search name, path, port, publisher…").color(GRAY2).size(14.0)).frame(egui::Frame::NONE).margin(Vec2::ZERO).font(egui::FontId::proportional(14.0)).desired_width(ui.available_width()));
                typed = r.changed();
            });
        });
        if typed {
            iv.show = ROWS;
        }
        let words: Vec<String> = iv.search.to_lowercase().split_whitespace().map(String::from).collect();
        let has = |text: &str| {
            let t = text.to_lowercase();
            words.iter().all(|w| t.contains(w.as_str()))
        };

        if iv.page == 2 {
            self.topic_history(ui, ctx, &mut iv, has);
        } else if let Some(d) = page.filter(|d| !d.taken.is_empty()) {
            let mut groups: Vec<(String, usize)> = vec![];
            for r in &d.rows {
                match groups.iter_mut().find(|g| g.0 == r.group) {
                    Some(g) => g.1 += 1,
                    None => groups.push((r.group.clone(), 1)),
                }
            }
            let flagged = d.rows.iter().filter(|r| r.flag > 0).count();
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::splat(6.0);
                if chip(ui, &format!("All {}", d.rows.len()), iv.group.is_none() && !iv.only_flagged, BLUE) {
                    iv.group = None;
                    iv.only_flagged = false;
                }
                if flagged > 0 && chip(ui, &format!("Worth a look {flagged}"), iv.only_flagged, Color32::from_rgb(255, 149, 0)) {
                    iv.only_flagged = !iv.only_flagged;
                }
                if groups.len() > 1 {
                    for (g, n) in &groups {
                        if chip(ui, &format!("{g} {n}"), iv.group.as_ref() == Some(g), BLUE) {
                            iv.group = if iv.group.as_ref() == Some(g) { None } else { Some(g.clone()) };
                        }
                    }
                }
            });
            let rows: Vec<&InspectRow> = d
                .rows
                .iter()
                .filter(|r| iv.group.as_ref().is_none_or(|g| *g == r.group) && (!iv.only_flagged || r.flag > 0))
                .filter(|r| words.is_empty() || has(&format!("{} {} {} {} {}", r.app.as_ref().map(|a| a.name.as_str()).unwrap_or(""), r.title, r.sub, r.status, r.details.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join(" "))))
                .collect();
            caption(ui, &d.summary);
            let n = rows.len().min(iv.show);
            group(ui, |ui| {
                if rows.is_empty() {
                    value_row(ui, if d.rows.is_empty() { "Nothing here right now" } else { "No match" }, "", if d.rows.is_empty() { GREEN } else { GRAY });
                }
                for (i, r) in rows.iter().take(n).enumerate() {
                    self.watch_row(ui, ctx, &mut iv.open, r, i + 1 == n);
                }
            });
            if rows.len() > n {
                ui.add_space(6.0);
                if link_row(ui, &format!("Show more ({} left)", rows.len() - n), BLUE, false).clicked() {
                    iv.show += ROWS;
                }
            }
            footnote(ui, &format!("Read {} in {:.1} s. ANGEL only looks: nothing is blocked, deleted or changed.", d.taken, d.took_ms as f64 / 1000.0));
        } else if iv.page == 0 && iv.error.is_none() {
            ui.add_space(8.0);
            group(ui, |ui| value_row(ui, "Reading…", "", GRAY));
            footnote(ui, "The first look checks every program behind this list. It can take a few seconds.");
        } else if iv.page == 1 {
            footnote(ui, deep_about(&iv.topic));
        }
        if let Some(e) = &iv.error {
            footnote(ui, e);
        }
        self.inspect = Some(iv);
        if start_deep {
            self.ask_inspect(1, true);
            if let Some(iv) = &mut self.inspect {
                iv.deep = Some(Inspection { running: true, now: "Starting".into(), ..iv.deep.take().unwrap_or_default() });
            }
        }
    }

    /// One line of a watcher's page; clicking opens its facts underneath.
    fn watch_row(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, open: &mut Option<String>, r: &InspectRow, last: bool) {
        let key = format!("{}|{}|{}|{}", r.group, r.title, if r.app.is_some() { r.sub.as_str() } else { "" }, r.details.iter().find(|d| matches!(d.0.as_str(), "Process ID" | "Where" | "When")).map(|d| d.1.as_str()).unwrap_or(&r.sub));
        let is_open = open.as_ref() == Some(&key);
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), if r.app.is_some() { 74.0 } else { 56.0 }), Sense::click());
        if resp.hovered() {
            ui.painter().rect_filled(rect, 0.0, Color32::from_rgb(246, 246, 248));
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let col = match r.flag {
            2 => RED,
            1 => Color32::from_rgb(255, 149, 0),
            _ => GREEN,
        };
        if let Some(a) = &r.app {
            self.session_row(ui, ctx, rect, r, a, col);
        } else {
        ui.painter().circle_filled(Pos2::new(rect.left() + 17.0, rect.center().y), 4.5, col);
        let w = rect.width() - 34.0 - 30.0;
        let left = rect.left() + 34.0;
        let title = one_line(ui, &r.title, bold(14.0), INK, w);
        ui.painter().galley(Pos2::new(left, rect.top() + 10.0), title, INK);
        let st = one_line(ui, &r.status, egui::FontId::proportional(11.5), if r.flag > 0 { col } else { GRAY }, w * 0.62);
        let sw = st.size().x;
        ui.painter().galley(Pos2::new(left, rect.top() + 32.0), st, GRAY);
        if !r.sub.is_empty() && w - sw > 40.0 {
            let sub = one_line(ui, &format!("  ·  {}", r.sub), egui::FontId::proportional(11.5), GRAY, w - sw);
            ui.painter().galley(Pos2::new(left + sw, rect.top() + 32.0), sub, GRAY);
        }
        }
        ui.painter().text(Pos2::new(rect.right() - 16.0, rect.center().y), egui::Align2::CENTER_CENTER, if is_open { "\u{E70E}" } else { "\u{E70D}" }, icon(10.0), GRAY2);
        if resp.clicked() {
            *open = if is_open { None } else { Some(key) };
        }
        if is_open {
            egui::Frame::new().fill(Color32::from_rgb(249, 249, 251)).inner_margin(egui::Margin { left: 34, right: 14, top: 6, bottom: 10 }).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.style_mut().interaction.selectable_labels = true; // facts can be copied
                if !r.details.iter().any(|d| d.0 == "Why") && r.flag > 0 {
                    fact(ui, "Why", &r.status);
                }
                for (k, v) in &r.details {
                    fact(ui, k, v);
                }
                if r.details.is_empty() && r.flag == 0 {
                    fact(ui, "Now", &if r.sub.is_empty() { r.status.clone() } else { format!("{} ({})", r.status, r.sub) });
                }
                if let Some(p) = &r.path {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if small_link(ui, "Show in folder") {
                            use std::os::windows::process::CommandExt;
                            if let Some(arg) = crate::popup::explorer_arg(p) {
                                let _ = std::process::Command::new("explorer.exe").raw_arg(arg).spawn();
                            }
                        }
                        ui.add_space(14.0);
                        if small_link(ui, "Copy path") {
                            ctx.copy_text(p.clone());
                        }
                    });
                }
            });
        }
        if !last {
            sep(ui, if r.app.is_some() { 60.0 } else { 34.0 });
        }
    }

    /// A script session: the app's own icon and name, then why it runs, then the command.
    fn session_row(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rect: Rect, r: &InspectRow, a: &angel_core::proto::RowApp, col: Color32) {
        let at = Rect::from_center_size(Pos2::new(rect.left() + 30.0, rect.center().y), Vec2::splat(32.0));
        let tex = a.icon.as_ref().and_then(|p| {
            self.icons
                .entry(p.clone())
                .or_insert_with(|| {
                    let px = crate::appicon::load(p)?;
                    let s = crate::appicon::SIZE;
                    Some(ctx.load_texture(format!("app:{p}"), egui::ColorImage::from_rgba_unmultiplied([s, s], &px), egui::TextureOptions::LINEAR))
                })
                .clone()
        });
        match tex {
            Some(t) => {
                ui.painter().image(t.id(), at, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
            }
            None => {
                ui.painter().rect_filled(at, 8.0, GRAY2);
                ui.painter().text(at.center(), egui::Align2::CENTER_CENTER, "?", bold(17.0), Color32::WHITE);
            }
        }
        // green / red dot on the icon's corner
        let dot = at.right_bottom() - Vec2::splat(2.0);
        ui.painter().circle_filled(dot, 6.0, CARD);
        ui.painter().circle_filled(dot, 4.5, col);
        let left = rect.left() + 60.0;
        let w = rect.right() - 30.0 - left;
        let when = one_line(ui, &a.when, egui::FontId::proportional(11.0), GRAY, 90.0);
        let ww = when.size().x;
        ui.painter().galley(Pos2::new(left + w - ww, rect.top() + 11.0), when, GRAY);
        let name = one_line(ui, &a.name, bold(14.5), INK, w - ww - 90.0);
        let nw = name.size().x;
        ui.painter().galley(Pos2::new(left, rect.top() + 9.0), name, INK);
        let prog = one_line(ui, &r.title, egui::FontId::proportional(12.0), GRAY, (w - ww - nw - 14.0).max(20.0));
        ui.painter().galley(Pos2::new(left + nw + 7.0, rect.top() + 11.0), prog, GRAY);
        let why = one_line(ui, &a.why, egui::FontId::proportional(12.0), if r.flag > 0 { col } else { INK }, w);
        ui.painter().galley(Pos2::new(left, rect.top() + 30.0), why, INK);
        let cmd = one_line(ui, &r.sub, egui::FontId::monospace(11.0), GRAY, w);
        ui.painter().galley(Pos2::new(left, rect.top() + 50.0), cmd, GRAY);
    }

    /// What this watcher reported so far, newest first; repeats of the same thing are one line.
    fn topic_history(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, iv: &mut InspectView, has: impl Fn(&str) -> bool) {
        let Some(all) = &iv.history else {
            ui.add_space(8.0);
            group(ui, |ui| value_row(ui, "Reading the log…", "", GRAY));
            return;
        };
        let shape = |a: &Alert| (a.process.clone(), a.headline.chars().filter(|c| !c.is_ascii_digit()).collect::<String>());
        let mut lines: Vec<(Alert, usize)> = vec![];
        let mut at = std::collections::HashMap::new();
        for a in all.iter().filter(|a| has(&format!("{} {} {} {} {}", a.headline, a.detail, a.path.as_deref().unwrap_or(""), a.signer.as_deref().unwrap_or(""), a.time))) {
            match at.get(&shape(a)) {
                Some(&i) => {
                    let l: &mut (Alert, usize) = &mut lines[i];
                    l.1 += 1;
                }
                None => {
                    at.insert(shape(a), lines.len());
                    lines.push((a.clone(), 1));
                }
            }
        }
        let shown: usize = lines.iter().map(|l| l.1).sum();
        caption(ui, &format!("{shown} ALERT{} · {} DIFFERENT · NEWEST FIRST", if shown == 1 { "" } else { "S" }, lines.len()));
        let n = lines.len().min(iv.show);
        group(ui, |ui| {
            if lines.is_empty() {
                value_row(ui, if all.is_empty() { "No alert from this defense yet" } else { "No match" }, "", if all.is_empty() { GREEN } else { GRAY });
            }
            for (i, (a, times)) in lines.iter().take(n).enumerate() {
                let mut show = a.clone();
                if *times > 1 {
                    show.headline = format!("{times}×  {}", a.headline);
                }
                self.alert_row(ui, ctx, &show, i + 1 == n);
            }
        });
        if lines.len() > n {
            ui.add_space(6.0);
            if link_row(ui, &format!("Show more ({} left)", lines.len() - n), BLUE, false).clicked() {
                iv.show += ROWS;
            }
        }
        footnote(ui, "From ANGEL's signed log. 12× = the same thing twelve times; the newest one opens.");
    }

    fn detail_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, a: &Alert) {
        let (glyph, color) = cat_look(a);
        ui.style_mut().interaction.selectable_labels = true; // facts can be copied
        ui.add_space(8.0);
        group(ui, |ui| {
            egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 14)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (b, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
                    ui.painter().rect_filled(b, 10.0, color);
                    ui.painter().text(b.center(), egui::Align2::CENTER_CENTER, glyph, icon(22.0), Color32::WHITE);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(a.category.title()).font(bold(17.0)).color(color));
                        ui.label(RichText::new(format!("{} · alert #{}", sev_name(a.severity), a.seq)).size(12.0).color(GRAY));
                    });
                });
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(&a.headline).font(bold(16.0)).color(INK)).wrap());
                if !a.detail.is_empty() {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(&a.detail).size(13.5).color(Color32::from_rgb(60, 60, 67))).wrap());
                }
            });
        });
        ui.add_space(10.0);
        let reading = self.full_rx.is_some();
        let copied = self.copied_at.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let (words, fill) = if copied { ("Copied", GREEN) } else if reading { ("Reading…", GRAY2) } else { ("Copy full analysis", BLUE) };
        if big_button(ui, words, fill).clicked() && !reading {
            crate::popup::copy_to_clipboard(&crate::popup::analysis(self.full.as_ref().unwrap_or(a)));
            self.copied_at = Some(Instant::now());
            ctx.request_repaint_after(Duration::from_millis(2050));
        }
        footnote(ui, "Copies everything: what happened, the full commands, the event tree, the connections and the file facts. Commands can hold passwords: read it before you send it.");
        caption(ui, "WHAT ANGEL SAW");
        group(ui, |ui| {
            let (d, t) = when(&a.time);
            let mut rows: Vec<(&str, String)> = vec![("Time", format!("{d}  {t}"))];
            if let Some(v) = &a.process {
                rows.push(("Program", v.clone()));
            }
            if let Some(v) = a.pid {
                rows.push(("Process ID", v.to_string()));
            }
            if let Some(v) = &a.account {
                rows.push(("Account", v.clone()));
            }
            if let Some(v) = &a.path {
                rows.push(("Path", v.clone()));
            }
            let n = rows.len();
            for (i, (k, v)) in rows.into_iter().enumerate() {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 9)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(k).size(11.5).color(GRAY));
                    let txt = if k == "Path" { RichText::new(v).monospace().size(12.5) } else { RichText::new(v).size(14.5) };
                    ui.add(egui::Label::new(txt.color(INK)).wrap());
                });
                if i + 1 < n {
                    sep(ui, 16.0);
                }
            }
        });
        for (k, v) in self.full.iter().flat_map(|f| &f.evidence) {
            caption(ui, &k.to_uppercase());
            group(ui, |ui| {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(angel_core::report::cut(v, 4000)).monospace().size(11.5).color(INK)).wrap());
                });
            });
        }
        caption(ui, "LOOK AT IT YOURSELF");
        group(ui, |ui| {
            let mut any = false;
            if let Some(p) = &a.path {
                any = true;
                if link_row(ui, "Show in folder", BLUE, true).clicked() {
                    use std::os::windows::process::CommandExt;
                    if let Some(arg) = crate::popup::explorer_arg(p) {
                        let _ = std::process::Command::new("explorer.exe").raw_arg(arg).spawn();
                    }
                }
                sep(ui, 16.0);
                if link_row(ui, "Copy path", BLUE, false).clicked() {
                    ctx.copy_text(p.clone());
                    self.msg = Some(("Path copied.".into(), false));
                }
            }
            if let Some(i) = a.inspect.as_deref().filter(|i| !i.starts_with("angel:")) {
                if any {
                    sep(ui, 16.0);
                }
                any = true;
                let label = crate::crt::inspect_label(i).trim_matches(['[', ']', ' ']).to_lowercase();
                let label = format!("{}{}", label[..1].to_uppercase(), &label[1..]);
                if link_row(ui, &label, BLUE, true).clicked() {
                    crate::popup::open_viewer_pub(i);
                }
            }
            if !any {
                value_row(ui, "Nothing to open", "", GRAY);
            }
        });
        footnote(ui, "These only SHOW you the item. ANGEL never deletes, blocks or quarantines anything.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_asked_only_when_the_engine_has_one() {
        let st = |open: bool| -> Option<Result<Status, String>> {
            let j = format!(r#"{{"version":"1","uptime_secs":0,"alerts_total":0,"ui_connected":true,"modules":[],"gate_ready":true,"open":{open}}}"#);
            Some(Ok(serde_json::from_str(&j).unwrap()))
        };
        assert!(!needs_password(&None), "not answered yet");
        assert!(!needs_password(&Some(Err("not reachable".into()))), "engine down");
        assert!(!needs_password(&st(true)), "no-password build");
        assert!(needs_password(&st(false)), "password build");
    }
}
