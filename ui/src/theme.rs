//! ANGEL look: dark, rounded, red for danger, the owner's logo. Segoe UI from Windows, Consolas for paths.

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, Rect, Sense, Stroke, TextureHandle, Ui, Vec2};
use std::sync::Arc;

pub const BG: Color32 = Color32::from_rgb(14, 12, 16);
pub const CARD: Color32 = Color32::from_rgb(24, 21, 27);
pub const LINE: Color32 = Color32::from_rgb(48, 42, 52);
pub const TEXT: Color32 = Color32::from_rgb(236, 232, 240);
pub const DIM: Color32 = Color32::from_rgb(150, 142, 158);
pub const RED: Color32 = Color32::from_rgb(255, 45, 61);
pub const RED_DEEP: Color32 = Color32::from_rgb(150, 12, 26);
pub const GOLD: Color32 = Color32::from_rgb(242, 210, 150);
pub const OK: Color32 = Color32::from_rgb(70, 210, 140);

pub fn setup(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let win = std::path::PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into())).join("Fonts");
    let mut add = |name: &str, file: &str, fam: FontFamily| {
        if let Ok(b) = std::fs::read(win.join(file)) {
            fonts.font_data.insert(name.into(), Arc::new(FontData::from_owned(b)));
            fonts.families.entry(fam).or_default().insert(0, name.into());
        }
    };
    add("segoe", "segoeui.ttf", FontFamily::Proportional);
    add("consolas", "consola.ttf", FontFamily::Monospace);
    if let Ok(b) = std::fs::read(win.join("seguisb.ttf")) {
        fonts.font_data.insert("segoe-bold".into(), Arc::new(FontData::from_owned(b)));
        fonts.families.insert(FontFamily::Name("bold".into()), vec!["segoe-bold".into(), "segoe".into()]);
    } else {
        fonts.families.insert(FontFamily::Name("bold".into()), fonts.families[&FontFamily::Proportional].clone());
    }
    // Windows' own icon font (Windows 11: Segoe Fluent Icons, Windows 10: Segoe MDL2 Assets)
    for f in ["SegoeIcons.ttf", "segmdl2.ttf"] {
        if let Ok(b) = std::fs::read(win.join(f)) {
            fonts.font_data.insert("icons".into(), Arc::new(FontData::from_owned(b)));
            fonts.families.insert(FontFamily::Name("icons".into()), vec!["icons".into(), "segoe".into()]);
            break;
        }
    }
    if !fonts.families.contains_key(&FontFamily::Name("icons".into())) {
        fonts.families.insert(FontFamily::Name("icons".into()), fonts.families[&FontFamily::Proportional].clone());
    }
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.panel_fill = Color32::TRANSPARENT;
    v.window_fill = BG;
    v.extreme_bg_color = Color32::from_rgb(10, 9, 12);
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = RED_DEEP;
    v.widgets.inactive.bg_fill = Color32::from_rgb(36, 32, 40);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(36, 32, 40);
    v.widgets.hovered.bg_fill = Color32::from_rgb(52, 46, 58);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(52, 46, 58);
    v.widgets.active.bg_fill = Color32::from_rgb(64, 56, 70);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(64, 56, 70);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.noninteractive] {
        w.corner_radius = 10.into();
    }
    // thin dark scrollbars only (no default Windows scrollbar)
    let mut style = (*ctx.global_style()).clone();
    style.visuals = v;
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.animation_time = 0.14;
    ctx.set_global_style(style);
}

/// Native Windows 11 look for a frameless window: rounded corners, dark mode, a coloured 1 px border
/// (no square box, no blue focus edge). Returns false until the window exists.
pub fn native_frame(title: &str, border: Color32) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND};
    use windows::Win32::UI::WindowsAndMessaging::FindWindowW;
    let t: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
    let Ok(hwnd) = (unsafe { FindWindowW(PCWSTR::null(), PCWSTR(t.as_ptr())) }) else { return false };
    if hwnd.is_invalid() {
        return false;
    }
    let corner = DWMWCP_ROUND;
    let dark: i32 = 1;
    let color: u32 = (border.b() as u32) << 16 | (border.g() as u32) << 8 | border.r() as u32; // COLORREF 0x00BBGGRR
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner as *const _ as _, 4);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, 4);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &color as *const _ as _, 4);
    }
    true
}

pub fn logo(ctx: &egui::Context) -> TextureHandle {
    let img = image::load_from_memory(include_bytes!("../../../assets/logo/angel_wide.png")).unwrap().to_rgba8();
    let (w, h) = img.dimensions();
    let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    ctx.load_texture("angel-logo", ci, egui::TextureOptions::LINEAR)
}

pub fn bold(size: f32) -> egui::FontId {
    egui::FontId::new(size, FontFamily::Name("bold".into()))
}

/// Rounded pill button. `danger` = red fill.
pub fn pill(ui: &mut Ui, text: &str, danger: bool) -> egui::Response {
    let (fill, stroke) = if danger { (RED_DEEP, Stroke::new(1.0, RED)) } else { (Color32::from_rgb(36, 32, 40), Stroke::new(1.0, LINE)) };
    ui.add(egui::Button::new(egui::RichText::new(text).font(bold(13.5)).color(TEXT)).fill(fill).stroke(stroke).corner_radius(18.0).min_size(Vec2::new(0.0, 34.0)))
}

/// Animated on/off switch.
pub fn toggle(ui: &mut Ui, on: &mut bool, enabled: bool) -> egui::Response {
    let size = Vec2::new(46.0, 26.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_responsive(resp.id, *on);
    let off_c = Color32::from_rgb(58, 52, 64);
    let on_c = if enabled { RED } else { Color32::from_rgb(120, 60, 66) };
    let fill = lerp(off_c, on_c, t);
    let p = ui.painter();
    p.rect_filled(rect, 13.0, fill);
    let x = egui::lerp((rect.left() + 13.0)..=(rect.right() - 13.0), t);
    p.circle_filled(egui::pos2(x, rect.center().y), 10.0, Color32::from_rgb(248, 246, 250));
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

/// Soft red glow behind a card.
pub fn glow(p: &egui::Painter, r: Rect, color: Color32) {
    for i in 1..=6 {
        let g = i as f32 * 3.0;
        let a = (40 - i * 6).max(4) as u8;
        p.rect_stroke(r.expand(g), 18.0 + g, Stroke::new(3.0, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)), egui::StrokeKind::Outside);
    }
}

/// Area of the screen not covered by the taskbar (left, top, right, bottom) in physical pixels.
pub fn work_area() -> (f32, f32, f32, f32) {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS};
    let mut r = RECT::default();
    unsafe {
        let _ = SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut r as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0));
    }
    (r.left as f32, r.top as f32, r.right as f32, r.bottom as f32)
}

pub fn dpi_scale() -> f32 {
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    (unsafe { GetDpiForSystem() } as f32 / 96.0).max(1.0)
}
