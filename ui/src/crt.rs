//! ANGEL alert renderer, "terminal" style (owner's screenshot 2026-12-17): the whole alert is drawn as an IMAGE
//! with per-pixel alpha (no window, no background). Left-aligned:
//!   ANGEL                                   < 1 / 2 >   X
//!   BACKDOOR PORT        (red chunky pixel font, red glow)
//!   CRITICAL · module: ports · ALERT #1
//!   headline (white mono)
//!   PATH:      value      (gray label column, white mono values)
//!   [ COPY PATH ]   [ OPEN FOLDER ]   [ DISMISS ]
//! The content sits at the BOTTOM of the image (the overlay lives in the far bottom-right corner).
//! base = static picture of one alert (built once); frame() = base + a light CRT touch (cheap, ~12 per second).

use ab_glyph::{point, Font, FontVec, PxScale, ScaleFont};
use angel_core::alert::Alert;

pub struct Fonts {
    /// "ANGEL" mark (Segoe UI Bold)
    bold: FontVec,
    /// big LED title (Bahnschrift Bold, DIN-like, as in the owner's reference)
    title: FontVec,
    /// body monospace (Cascadia Mono Regular) and its bold (CRITICAL, buttons)
    mono: FontVec,
    monob: FontVec,
}

impl Fonts {
    pub fn load() -> Option<Fonts> {
        use ab_glyph::VariableFont;
        let dir = std::path::PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into())).join("Fonts");
        let rd = |f: &str| std::fs::read(dir.join(f)).ok().and_then(|b| FontVec::try_from_vec(b).ok());
        let weight = |mut f: FontVec, w: f32| {
            f.set_variation(b"wght", w);
            f
        };
        Some(Fonts {
            bold: rd("segoeuib.ttf").or_else(|| rd("arialbd.ttf"))?,
            title: rd("bahnschrift.ttf").map(|f| weight(f, 700.0)).or_else(|| rd("arialbd.ttf"))?, // fallback only
            mono: rd("CascadiaMono.ttf").map(|f| weight(f, 400.0)).or_else(|| rd("consola.ttf"))?,
            monob: rd("CascadiaMono.ttf").map(|f| weight(f, 700.0)).or_else(|| rd("consolab.ttf"))?,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Hit {
    Settings,
    Close,
    Prev,
    Next,
    Copy,
    /// the whole analysis as text
    CopyAll,
    Open,
    Inspect,
    Dismiss,
    Mute,
    Minimize,
}

/// Button text for an alert's "look at it yourself" target.
pub fn inspect_label(t: &str) -> &'static str {
    match t {
        "accounts" => "[ OPEN ACCOUNTS ]",
        "rdp" => "[ OPEN RDP SETTINGS ]",
        "tasks" => "[ OPEN TASKS ]",
        "services" => "[ OPEN SERVICES ]",
        "angel:scan" => "[ OPEN SCAN RESULTS ]",
        _ => "[ OPEN REGISTRY ]",
    }
}

pub struct Base {
    pub w: usize,
    pub h: usize,
    r: Vec<f32>,
    g: Vec<f32>,
    b: Vec<f32>,
    /// soft dark shadow around the letters (keeps them readable over a light desktop)
    halo: Vec<f32>,
    /// clickable areas in image pixels: (x0, y0, x1, y1)
    pub hits: Vec<(Hit, [f32; 4])>,
}

struct Mask {
    w: usize,
    h: usize,
    v: Vec<f32>,
}

impl Mask {
    fn new(w: usize, h: usize) -> Mask {
        Mask { w, h, v: vec![0.0; w * h] }
    }
    /// move everything down by `dy` pixels (content goes to the bottom of the image)
    fn shift_down(&mut self, dy: usize) {
        if dy == 0 || dy >= self.h {
            return;
        }
        let w = self.w;
        self.v.copy_within(0..(self.h - dy) * w, dy * w);
        self.v[..dy * w].fill(0.0);
    }
}

fn width(font: &FontVec, size: f32, text: &str) -> f32 {
    let f = font.as_scaled(PxScale::from(size));
    let mut w = 0.0;
    let mut prev = None;
    for c in text.chars() {
        let id = f.glyph_id(c);
        if let Some(p) = prev {
            w += f.kern(p, id);
        }
        w += f.h_advance(id);
        prev = Some(id);
    }
    w
}

/// Draw text with its left edge at x and its top at y. Returns the width.
fn draw(m: &mut Mask, font: &FontVec, size: f32, x: f32, y: f32, text: &str) -> f32 {
    let f = font.as_scaled(PxScale::from(size));
    let base = y + f.ascent();
    let mut cx = x;
    let mut prev = None;
    for c in text.chars() {
        let id = f.glyph_id(c);
        if let Some(p) = prev {
            cx += f.kern(p, id);
        }
        let g = id.with_scale_and_position(PxScale::from(size), point(cx, base));
        if let Some(o) = font.outline_glyph(g) {
            let bb = o.px_bounds();
            o.draw(|gx, gy, cov| {
                let px = bb.min.x as i32 + gx as i32;
                let py = bb.min.y as i32 + gy as i32;
                if px >= 0 && py >= 0 && (px as usize) < m.w && (py as usize) < m.h {
                    let i = py as usize * m.w + px as usize;
                    m.v[i] = m.v[i].max(cov);
                }
            });
        }
        cx += f.h_advance(id);
        prev = Some(id);
    }
    cx - x
}

/// Anti-aliased thick line (for the close X).
fn line(m: &mut Mask, x0: f32, y0: f32, x1: f32, y1: f32, th: f32) {
    let (minx, maxx) = (x0.min(x1) - th, x0.max(x1) + th);
    let (miny, maxy) = (y0.min(y1) - th, y0.max(y1) + th);
    let (dx, dy) = (x1 - x0, y1 - y0);
    let len2 = dx * dx + dy * dy;
    for y in (miny.max(0.0) as usize)..(maxy.min(m.h as f32 - 1.0) as usize) {
        for x in (minx.max(0.0) as usize)..(maxx.min(m.w as f32 - 1.0) as usize) {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let t = (((px - x0) * dx + (py - y0) * dy) / len2).clamp(0.0, 1.0);
            let d = ((px - x0 - t * dx).powi(2) + (py - y0 - t * dy).powi(2)).sqrt();
            let c = (th / 2.0 + 0.5 - d).clamp(0.0, 1.0);
            let i = y * m.w + x;
            m.v[i] = m.v[i].max(c);
        }
    }
}

/// Small gear icon: ring + 8 teeth, outline style to match the thin X.
fn gear(m: &mut Mask, cx: f32, cy: f32, r: f32, s: f32) {
    let (x0, x1) = ((cx - r - 2.0).max(0.0) as usize, (cx + r + 2.0).min(m.w as f32 - 1.0) as usize);
    let (y0, y1) = ((cy - r - 2.0).max(0.0) as usize, (cy + r + 2.0).min(m.h as f32 - 1.0) as usize);
    let th = 1.2 * s;
    for y in y0..=y1 {
        for x in x0..=x1 {
            let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
            let ring = (th / 2.0 + 0.5 - (d - r * 0.62).abs()).clamp(0.0, 1.0);
            let hub = (th / 2.0 + 0.5 - (d - r * 0.25).abs()).clamp(0.0, 1.0);
            let i = y * m.w + x;
            m.v[i] = m.v[i].max(ring).max(hub);
        }
    }
    for k in 0..8 {
        let a = k as f32 * std::f32::consts::FRAC_PI_4;
        let (c, sn) = (a.cos(), a.sin());
        line(m, cx + c * r * 0.62, cy + sn * r * 0.62, cx + c * r, cy + sn * r, 2.2 * s);
    }
}

/// Word wrap; words longer than the line (paths, hashes) are cut by characters.
fn wrap(font: &FontVec, size: f32, text: &str, maxw: f32) -> Vec<String> {
    let mut lines = vec![];
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let try_ = if cur.is_empty() { word.to_string() } else { format!("{cur} {word}") };
        if width(font, size, &try_) <= maxw {
            cur = try_;
            continue;
        }
        if !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if width(font, size, word) <= maxw {
            cur = word.to_string();
        } else {
            for ch in word.chars() {
                let t = format!("{cur}{ch}");
                if width(font, size, &t) > maxw && !cur.is_empty() {
                    lines.push(std::mem::take(&mut cur));
                    cur.push(ch);
                } else {
                    cur = t;
                }
            }
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn blur(src: &[f32], w: usize, h: usize, r: usize) -> Vec<f32> {
    // two passes of a separable box blur ~ gaussian
    let r = r.max(1);
    let mut a = src.to_vec();
    let mut tmp = vec![0.0; w * h];
    let n = (2 * r + 1) as f32;
    for _ in 0..2 {
        for y in 0..h {
            let row = &a[y * w..(y + 1) * w];
            let mut s: f32 = row[..r.min(w)].iter().sum();
            for x in 0..w {
                if x + r < w {
                    s += row[x + r];
                }
                if x > r {
                    s -= row[x - r - 1];
                }
                tmp[y * w + x] = s / n;
            }
        }
        for x in 0..w {
            let mut s = 0.0;
            for y in 0..r.min(h) {
                s += tmp[y * w + x];
            }
            for y in 0..h {
                if y + r < h {
                    s += tmp[(y + r) * w + x];
                }
                if y > r {
                    s -= tmp[(y - r - 1) * w + x];
                }
                a[y * w + x] = s / n;
            }
        }
    }
    a
}

/// LED-panel look of the reference title: the letters are snapped to a fine grid of square cells,
/// each lit cell bright with a dim 1-px seam on its right/bottom edge (the visible dot grid).
fn ledify(m: &Mask, cell: usize) -> Vec<f32> {
    let mut out = vec![0.0; m.w * m.h];
    for cy in (0..m.h).step_by(cell) {
        for cx in (0..m.w).step_by(cell) {
            let (mut s, mut n) = (0.0, 0.0);
            for y in cy..(cy + cell).min(m.h) {
                for x in cx..(cx + cell).min(m.w) {
                    s += m.v[y * m.w + x];
                    n += 1.0;
                }
            }
            // WARNING-sign dot matrix (owner's image 2): every lit cell is one ROUND dot with a dark gap
            if n > 0.0 && s / n >= 0.4 {
                let c = cell as f32;
                let (ox, oy) = (cx as f32 + c / 2.0, cy as f32 + c / 2.0);
                let rad = c * 0.42;
                for y in cy..(cy + cell).min(m.h) {
                    for x in cx..(cx + cell).min(m.w) {
                        let d = ((x as f32 + 0.5 - ox).powi(2) + (y as f32 + 0.5 - oy).powi(2)).sqrt();
                        out[y * m.w + x] = (rad + 0.5 - d).clamp(0.0, 1.0);
                    }
                }
            }
        }
    }
    out
}
pub struct View<'a> {
    pub alert: Option<&'a Alert>,
    pub index: usize,
    pub count: usize,
    pub hover: Option<Hit>,
    /// the copy button that was just pressed
    pub copied: Option<Hit>,
    /// the alert chime is currently OFF (draw the mute glyph lit)
    pub muted: bool,
}

// ---------------------------------------------------------------------------------------------
// Pixel font reverse-engineered from the owner's "WARNING" sign: letters on an 8 x 10 grid,
// strokes 2 cells thick, outer corners cut at 45 degrees, serifed I. Each big pixel is filled
// with a fine dot screen (the texture inside the reference's strokes).
const GLYPH_H: usize = 10;

fn glyph(c: char) -> Option<[&'static str; GLYPH_H]> {
    Some(match c {
        'A' => [".######.", "########", "##....##", "##....##", "########", "########", "##....##", "##....##", "##....##", "##....##"],
        'B' => ["#######.", "########", "##....##", "##....##", "#######.", "#######.", "##....##", "##....##", "########", "#######."],
        'C' => [".######.", "########", "##....##", "##......", "##......", "##......", "##......", "##....##", "########", ".######."],
        'D' => ["######..", "#######.", "##...###", "##....##", "##....##", "##....##", "##....##", "##...###", "#######.", "######.."],
        'E' => ["########", "########", "##......", "##......", "######..", "######..", "##......", "##......", "########", "########"],
        'F' => ["########", "########", "##......", "##......", "######..", "######..", "##......", "##......", "##......", "##......"],
        'G' => [".######.", "########", "##....##", "##......", "##..####", "##..####", "##....##", "##....##", "########", ".######."],
        'H' => ["##....##", "##....##", "##....##", "##....##", "########", "########", "##....##", "##....##", "##....##", "##....##"],
        'I' => ["######", "######", "..##..", "..##..", "..##..", "..##..", "..##..", "..##..", "######", "######"],
        'J' => ["......##", "......##", "......##", "......##", "......##", "......##", "##....##", "##....##", "########", ".######."],
        'K' => ["##...###", "##..###.", "##.###..", "#####...", "####....", "####....", "#####...", "##.###..", "##..###.", "##...###"],
        'L' => ["##......", "##......", "##......", "##......", "##......", "##......", "##......", "##......", "########", "########"],
        'M' => ["##....##", "###..###", "########", "##.##.##", "##.##.##", "##....##", "##....##", "##....##", "##....##", "##....##"],
        'N' => ["##....##", "###...##", "###...##", "####..##", "##.##.##", "##.##.##", "##..####", "##...###", "##...###", "##....##"],
        'O' | '0' => [".######.", "########", "##....##", "##....##", "##....##", "##....##", "##....##", "##....##", "########", ".######."],
        'P' => ["#######.", "########", "##....##", "##....##", "########", "#######.", "##......", "##......", "##......", "##......"],
        'Q' => [".######.", "########", "##....##", "##....##", "##....##", "##.##.##", "##..####", "##...##.", "#######.", ".###.###"],
        'R' => ["#######.", "########", "##....##", "##....##", "########", "#######.", "##..##..", "##...##.", "##....##", "##....##"],
        'S' => [".######.", "########", "##......", "##......", "#######.", ".#######", "......##", "......##", "########", ".######."],
        'T' => ["########", "########", "...##...", "...##...", "...##...", "...##...", "...##...", "...##...", "...##...", "...##..."],
        'U' => ["##....##", "##....##", "##....##", "##....##", "##....##", "##....##", "##....##", "##....##", "########", ".######."],
        'V' => ["##....##", "##....##", "##....##", "##....##", "##....##", ".##..##.", ".##..##.", "..####..", "..####..", "...##..."],
        'W' => ["##....##", "##....##", "##....##", "##.##.##", "##.##.##", "##.##.##", "########", "###..###", ".##..##.", ".#....#."],
        'X' => ["##....##", "##....##", ".##..##.", "..####..", "...##...", "...##...", "..####..", ".##..##.", "##....##", "##....##"],
        'Y' => ["##....##", "##....##", ".##..##.", "..####..", "...##...", "...##...", "...##...", "...##...", "...##...", "...##..."],
        'Z' => ["########", "########", ".....##.", "....##..", "...##...", "..##....", ".##.....", "##......", "########", "########"],
        '1' => ["...##...", "..###...", ".####...", "...##...", "...##...", "...##...", "...##...", "...##...", ".######.", ".######."],
        '2' => [".######.", "########", "##....##", "......##", ".######.", "######..", "##......", "##......", "########", "########"],
        '3' => [".######.", "########", "......##", "......##", "..#####.", "..#####.", "......##", "......##", "########", ".######."],
        '4' => ["##....##", "##....##", "##....##", "##....##", "########", "########", "......##", "......##", "......##", "......##"],
        '5' => ["########", "########", "##......", "##......", "#######.", "########", "......##", "......##", "########", "#######."],
        '6' => [".######.", "########", "##......", "##......", "#######.", "########", "##....##", "##....##", "########", ".######."],
        '7' => ["########", "########", "......##", ".....##.", "....##..", "...##...", "...##...", "...##...", "...##...", "...##..."],
        '8' => [".######.", "########", "##....##", "##....##", ".######.", ".######.", "##....##", "##....##", "########", ".######."],
        '9' => [".######.", "########", "##....##", "##....##", "########", ".#######", "......##", "......##", "########", ".######."],
        '-' => ["......", "......", "......", "......", "######", "######", "......", "......", "......", "......"],
        '/' => ["......##", "......##", ".....##.", "....##..", "...##...", "...##...", "..##....", ".##.....", "##......", "##......"],
        '.' => ["..", "..", "..", "..", "..", "..", "..", "..", "##", "##"],
        '!' => ["##", "##", "##", "##", "##", "##", "##", "..", "##", "##"],
        ' ' => ["...", "...", "...", "...", "...", "...", "...", "...", "...", "..."],
        _ => return None,
    })
}

/// Draw `text` in the pixel font, centred in [pad, pad+cw], top at y. Returns the big-pixel size.
fn pixel_title(m: &mut Mask, text: &str, pad: f32, cw: f32, y: f32, max_px: f32) -> f32 {
    const GAP: usize = 1; // letters close together, as on the WARNING sign
    let gl: Vec<[&str; GLYPH_H]> = text.to_uppercase().chars().filter_map(glyph).collect();
    let cells: usize = gl.iter().map(|g| g[0].len()).sum::<usize>() + GAP * gl.len().saturating_sub(1);
    // One size for every pop-up: a title is drawn at the size a reference-length title (REF cells)
    // would be, so a short word ("PERSISTENCE") no longer balloons to max_px while longer titles
    // shrink. Only a title longer than REF is shrunk further so it still fits the width.
    const REF: usize = 132;
    let p = (cw / cells.max(REF) as f32).min(max_px);
    let x0 = pad + (cw - p * cells as f32) / 2.0;
    let sub = (p / 2.0).round().max(2.0) as i32; // fine dot screen inside each big pixel
    let mut cx = 0usize;
    for g in &gl {
        for (r, row) in g.iter().enumerate() {
            for (c, ch) in row.bytes().enumerate() {
                if ch != b'#' {
                    continue;
                }
                let (ax, ay) = ((x0 + (cx + c) as f32 * p).round() as i32, (y + r as f32 * p).round() as i32);
                let (bx, by) = ((x0 + (cx + c + 1) as f32 * p).round() as i32, (y + (r + 1) as f32 * p).round() as i32);
                for py in ay.max(0)..by.min(m.h as i32) {
                    for qx in ax.max(0)..bx.min(m.w as i32) {
                        let seam = qx.rem_euclid(sub) == sub - 1 || py.rem_euclid(sub) == sub - 1;
                        m.v[py as usize * m.w + qx as usize] = if seam { 0.62 } else { 1.0 };
                    }
                }
            }
        }
        cx += g[0].len() + GAP;
    }
    p
}

/// font size whose monospace cell is `adv` pixels wide
fn cell(font: &FontVec, adv: f32) -> f32 {
    adv * 100.0 / width(font, 100.0, "0")
}

// Layout measured on the owner's reference (content width 460 px): every size below is
// reference-px * s, so the overlay is the same picture at any DPI.
pub fn build(f: &Fonts, v: &View, w: usize, h: usize, s: f32) -> Base {
    let mut title = Mask::new(w, h);
    let mut white = Mask::new(w, h);
    let mut dim = Mask::new(w, h);
    let mut label = Mask::new(w, h);
    let mut red = Mask::new(w, h);
    let mut hits: Vec<(Hit, [f32; 4])> = vec![];
    let pad = 10.0 * s;
    let right = w as f32 - 10.0 * s;
    let cw = right - pad;
    let centre = |wd: f32| (pad + (cw - wd) / 2.0).max(pad);
    let mut y = 8.0 * s;

    // ---- top line: ANGEL ............ [mute] [min] < 1 / 2 >   X
    draw(&mut white, &f.bold, 19.5 * s, pad, y - 3.0 * s, "ANGEL");
    let xs = 9.0 * s; // small (owner)
    let (x1, y1) = (right - xs, y + 4.0 * s);
    line(&mut dim, x1, y1, x1 + xs, y1 + xs, 1.2 * s);
    line(&mut dim, x1 + xs, y1, x1, y1 + xs, 1.2 * s);
    hits.push((Hit::Close, [x1 - 8.0 * s, y - 4.0 * s, right + 8.0 * s, y + 24.0 * s]));

    // Right-to-left cluster next to the X: [minimize] [mute] [< n/m >]. Short text glyphs so no
    // icon font is needed:  mute on -> "<))" (chime plays); mute off -> "<x" (silenced, drawn red);
    // minimize -> "_" (keep alerts in the tray, no pop-up window).
    let gs = cell(&f.monob, 0.0150 * cw);
    let mut rx = x1 - 16.0 * s; // left edge of the X area; walk leftwards from here

    let min_txt = "_";
    let mw2 = width(&f.monob, gs, min_txt);
    rx -= mw2;
    draw(if v.hover == Some(Hit::Minimize) { &mut red } else { &mut dim }, &f.monob, gs, rx, y + 1.0 * s, min_txt);
    hits.push((Hit::Minimize, [rx - 6.0 * s, y - 4.0 * s, rx + mw2 + 6.0 * s, y + 24.0 * s]));

    let mute_txt = if v.muted { "<x" } else { "<))" };
    let mw = width(&f.monob, gs, mute_txt);
    rx -= 12.0 * s + mw;
    draw(if v.muted || v.hover == Some(Hit::Mute) { &mut red } else { &mut dim }, &f.monob, gs, rx, y + 1.0 * s, mute_txt);
    hits.push((Hit::Mute, [rx - 6.0 * s, y - 4.0 * s, rx + mw + 6.0 * s, y + 24.0 * s]));

    if v.count > 1 {
        let txt = format!("< {} / {} >", v.index + 1, v.count);
        let ts = cell(&f.mono, 0.0145 * cw); // small (owner)
        let tw = width(&f.mono, ts, &txt);
        let tx = rx - 14.0 * s - tw;
        draw(&mut dim, &f.mono, ts, tx, y + 2.0 * s, &txt);
        let ch = width(&f.mono, ts, "<");
        hits.push((Hit::Prev, [tx - 8.0 * s, y - 4.0 * s, tx + ch + 8.0 * s, y + 24.0 * s]));
        hits.push((Hit::Next, [tx + tw - ch - 8.0 * s, y - 4.0 * s, tx + tw + 8.0 * s, y + 24.0 * s]));
    }
    y += 30.0 * s;

    let Some(a) = v.alert else {
        return finish(w, h, title, white, dim, label, red, hits);
    };

    // ---- pixel-font title (owner's WARNING sign), fitted to the content width
    let t = a.category.title();
    let px = pixel_title(&mut title, t, pad, cw, y, 5.0 * s);
    y += px * GLYPH_H as f32 + 12.0 * s;

    // ---- CRITICAL · module: ports · ALERT #1   (centred)
    let ss = cell(&f.mono, 0.0215 * cw);
    let sev = format!("{:?}", a.severity).to_uppercase();
    let rest = format!("  ·  ALERT #{}", a.seq); // no module name (owner)
    let sx = centre(width(&f.monob, ss, &sev) + width(&f.mono, ss, &rest));
    let x = sx + draw(&mut red, &f.monob, ss, sx, y, &sev);
    draw(&mut dim, &f.mono, ss, x, y, &rest);
    y += 34.0 * s;

    // ---- headline (centred, white)
    let hs = cell(&f.mono, 0.0175 * cw); // smaller (owner)
    // one full-width line (a headline just a bit too long shrinks up to 20 % to stay on one line);
    // longer text simply adds more lines (owner)
    let full = width(&f.mono, hs, &a.headline);
    let hs = if full > cw && full <= cw * 1.25 { hs * cw / full * 0.995 } else { hs };
    for l in wrap(&f.mono, hs, &a.headline, cw).into_iter().take(8) {
        draw(&mut white, &f.mono, hs, centre(width(&f.mono, hs, &l)), y, &l);
        y += hs * 1.32;
    }
    y += 18.0 * s;

    // ---- LABEL:  value rows (left, one column)
    let ks = cell(&f.mono, 0.01526 * cw);
    let col = pad + 87.0 * s;
    let vw = right - col;
    let mut row = |name: &str, val: &str, max: usize, white: &mut Mask, label: &mut Mask, y: &mut f32| {
        draw(label, &f.mono, ks, pad, *y, name);
        for l in wrap(&f.mono, ks, val, vw).into_iter().take(max) {
            draw(white, &f.mono, ks, col, *y, &l);
            *y += 17.5 * s;
        }
        *y += 2.5 * s;
    };
    if let Some(acc) = &a.account {
        row("ACCOUNT:", acc, 2, &mut white, &mut label, &mut y);
    }
    if let Some(p) = &a.path {
        row("PATH:", p, 3, &mut white, &mut label, &mut y);
    }
    if let Some(k) = a.inspect.as_deref().and_then(|i| i.strip_prefix("reg:")) {
        row("REGISTRY:", k, 3, &mut white, &mut label, &mut y);
    }
    if a.process.is_some() || a.pid.is_some() {
        let p = format!("{}{}", a.process.clone().unwrap_or_default(), a.pid.map(|p| format!(" (pid {p})")).unwrap_or_default());
        row("PROCESS:", p.trim(), 1, &mut white, &mut label, &mut y);
    }
    if let Some(sg) = &a.signer {
        row("SIGNED BY:", sg, 1, &mut white, &mut label, &mut y);
    }
    if let Some(hsh) = &a.sha256 {
        // two equal halves, as in the reference
        let half = hsh.len().div_ceil(2);
        let split = if hsh.is_char_boundary(half) { format!("{} {}", &hsh[..half], &hsh[half..]) } else { hsh.clone() };
        row("SHA-256:", &split, 2, &mut white, &mut label, &mut y);
    }
    row("TIME:", &a.time.chars().take(19).collect::<String>().replace('T', "  "), 1, &mut white, &mut label, &mut y);
    y += 14.0 * s;

    // ---- [ COPY PATH ]   [ OPEN FOLDER ]   [ DISMISS ]   (first at the left edge, last at the right edge)
    let bs = cell(&f.monob, 0.0175 * cw); // a little smaller than the reference (owner)
    let mut btns: Vec<(Hit, String)> = vec![];
    if a.path.is_some() {
        btns.push((Hit::Copy, if v.copied == Some(Hit::Copy) { "[ COPIED ]".into() } else { "[ COPY PATH ]".into() }));
    }
    btns.push((Hit::CopyAll, if v.copied == Some(Hit::CopyAll) { "[ COPIED ]".into() } else { "[ COPY ALL ]".into() }));
    if a.path.is_some() {
        btns.push((Hit::Open, "[ OPEN FOLDER ]".into()));
    }
    if let Some(i) = &a.inspect {
        btns.push((Hit::Inspect, inspect_label(i).into()));
    }
    btns.push((Hit::Dismiss, "[ DISMISS ]".into()));
    // one centred line; when they do not fit (4 buttons), two centred lines
    let all: Vec<(Hit, String, f32)> = btns.into_iter().map(|(h, t)| { let bw = width(&f.monob, bs, &t); (h, t, bw) }).collect();
    // close together (owner), group centred; four buttons move a little closer to stay on one line
    let text_w = all.iter().map(|b| b.2).sum::<f32>();
    let gap = if text_w + 18.0 * s * (all.len() as f32 - 1.0) <= cw { 18.0 * s } else { 11.0 * s };
    let line_w = |l: &[(Hit, String, f32)]| l.iter().map(|b| b.2).sum::<f32>() + gap * (l.len() as f32 - 1.0);
    let lines: Vec<Vec<(Hit, String, f32)>> = if line_w(&all) <= cw || all.len() < 3 {
        vec![all]
    } else {
        let mid = all.len() / 2;
        vec![all[..mid].to_vec(), all[mid..].to_vec()]
    };
    for line in lines {
        let mut bx = centre(line_w(&line));
        for (hit, text, bw) in line {
            let target = if hit == Hit::Dismiss || v.hover == Some(hit) { &mut red } else { &mut white };
            draw(target, &f.monob, bs, bx, y, &text);
            hits.push((hit, [bx - 4.0 * s, y - 6.0 * s, bx + bw + 4.0 * s, y + bs * 1.4]));
            bx += bw + gap;
        }
        y += bs * 2.0;
    }
    finish(w, h, title, white, dim, label, red, hits)
}

/// Colour the masks (reference palette) and build the soft readability shadow.
#[allow(clippy::too_many_arguments)]
/// The minimised alert: one small line in the top-right corner of the window ("ANGEL  3 ALERTS  [ SHOW ]").
/// `right` = the last pixel column that is on the screen. Returns the picture and the chip's box.
pub fn build_mini(f: &Fonts, count: usize, right: f32, w: usize, h: usize, s: f32) -> (Base, [f32; 4]) {
    let m = || Mask::new(w, h);
    let (mut white, mut dim, mut red) = (m(), m(), m());
    let (t, gap, padx) = (17.0 * s, 11.0 * s, 14.0 * s);
    let n = if count > 99 { "99+".to_string() } else { count.to_string() };
    let n = format!("{n} ALERT{}", if count == 1 { "" } else { "S" });
    let show = "[ SHOW ]";
    let (wa, wn, ws) = (width(&f.bold, t, "ANGEL"), width(&f.monob, t, &n), width(&f.mono, t, show));
    let x1 = right.min(w as f32) - 4.0 * s;
    let x0 = (x1 - wa - wn - ws - 2.0 * gap - 2.0 * padx).max(0.0);
    let (y0, y1) = (4.0 * s, 40.0 * s);
    let y = (y0 + y1) / 2.0 - t * 0.6;
    draw(&mut white, &f.bold, t, x0 + padx, y, "ANGEL");
    draw(&mut red, &f.monob, t, x0 + padx + wa + gap, y, &n);
    draw(&mut dim, &f.mono, t, x0 + padx + wa + gap + wn + gap, y, show);
    (finish(w, h, m(), white, dim, m(), red, vec![]), [x0, y0, x1, y1])
}

/// Put the chip's dark pill behind its text: readable on any wallpaper and clickable everywhere.
pub fn pill(px: &mut [u8], w: usize, r: [f32; 4]) {
    let rad = (r[3] - r[1]) / 2.0;
    for y in r[1] as usize..r[3] as usize {
        for x in r[0] as usize..(r[2] as usize).min(w) {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let cx = fx.clamp(r[0] + rad, r[2] - rad);
            let cov = (rad + 0.5 - ((fx - cx).powi(2) + (fy - r[1] - rad).powi(2)).sqrt()).clamp(0.0, 1.0) * 0.9;
            let p = &mut px[(y * w + x) * 4..][..4];
            // premultiplied "text over pill"
            let k = 1.0 - p[3] as f32 / 255.0;
            for (c, base) in p[..3].iter_mut().zip([16.0, 14.0, 18.0]) {
                *c = (*c as f32 + base * cov * k).min(255.0) as u8;
            }
            p[3] = (p[3] as f32 + 255.0 * cov * k).min(255.0) as u8;
        }
    }
}

fn finish(w: usize, h: usize, title: Mask, white: Mask, dim: Mask, label: Mask, red: Mask, hits: Vec<(Hit, [f32; 4])>) -> Base {
    let n = w * h;
    let s = (w as f32 / 480.0).max(1.0);
    let tg1 = blur(&title.v, w, h, (3.0 * s) as usize);
    let tg2 = blur(&title.v, w, h, (10.0 * s) as usize);
    let rg = blur(&red.v, w, h, (2.0 * s) as usize);
    let mut r = vec![0.0; n];
    let mut g = vec![0.0; n];
    let mut b = vec![0.0; n];
    for i in 0..n {
        // title #ff5a4e lit cells + red glow; white #f2f2f2; dim #b4b4b4; labels #8c8c8c; red #ec5548
        let t = title.v[i];
        let glow = tg1[i] * 0.75 + tg2[i] * 0.6;
        let (wv, dv, lv) = (white.v[i] * 0.95, dim.v[i] * 0.71, label.v[i] * 0.55);
        let rv = red.v[i] + rg[i] * 0.25;
        // title = the WARNING sign's deep red (#dc1e18) with a red glow
        r[i] = t * 0.86 + glow * 0.9 + wv + dv + lv + rv * 0.93;
        g[i] = t * 0.12 + glow * 0.06 + wv + dv + lv + rv * 0.33;
        b[i] = t * 0.09 + glow * 0.05 + wv + dv + lv + rv * 0.28;
    }
    let all: Vec<f32> = (0..n).map(|i| (title.v[i] + white.v[i] + dim.v[i] + label.v[i] + red.v[i]).min(1.0)).collect();
    let mut halo: Vec<f32> = blur(&all, w, h, (3.0 * s) as usize).into_iter().map(|v| (v * 3.0).min(0.72)).collect();
    // Windows only sends clicks to pixels that are not fully transparent: give every button area an
    // invisible 1/255 alpha so a click between the letters / inside the gear still lands
    for (_, r) in &hits {
        for y in (r[1].max(0.0) as usize)..(r[3].min(h as f32) as usize) {
            for x in (r[0].max(0.0) as usize)..(r[2].min(w as f32) as usize) {
                let i = y * w + x;
                halo[i] = halo[i].max(1.5 / 255.0);
            }
        }
    }
    Base { w, h, r, g, b, halo, hits }
}
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }
    pub fn f(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 40) as f32 / (1u64 << 24) as f32
    }
}

/// One frame: light CRT touch (1 px colour fringe, faint scanlines, rare small glitch slice, slight flicker).
/// Output = premultiplied RGBA; pure black = alpha 0 = see-through.
/// Glitch entrance / exit: the alert breaks in as torn, colour-split slices that snap into place.
/// `p` = how far in it is (0 = nothing yet, 1 = clean). Pixels are RGBA premultiplied.
pub fn glitch_transition(px: &mut [u8], w: usize, h: usize, p: f32, rng: &mut Rng, s: f32) {
    let p = p.clamp(0.0, 1.0);
    if p >= 1.0 {
        return;
    }
    let inv = 1.0 - p;
    // hard flicker in the first frames (on / off, never a fade)
    if p < 0.4 && rng.f() < 0.4 {
        px.fill(0);
        return;
    }
    let src = px.to_vec();
    let split = ((4.0 + 18.0 * inv) * s) as i32;
    let mut y = 0usize;
    while y < h {
        let bh = ((2.0 + rng.f() * (6.0 + 46.0 * inv)) * s) as usize + 1;
        let torn = rng.f() < 0.2 + 0.7 * inv;
        let shift = if torn { ((rng.f() * 2.0 - 1.0) * w as f32 * 0.38 * inv) as i32 } else { 0 };
        let drop = rng.f() < 0.55 * inv * inv;
        let flash = torn && rng.f() < 0.25 * inv; // a bright white bar now and then
        for yy in y..(y + bh).min(h) {
            let row = yy * w;
            for x in 0..w {
                let d = (row + x) * 4;
                if drop {
                    px[d..d + 4].fill(0);
                    continue;
                }
                let sx = x as i32 - shift;
                let at = |xx: i32, c: usize| if xx < 0 || xx >= w as i32 { 0u8 } else { src[(row + xx as usize) * 4 + c] };
                let (r, g, b) = (at(sx + split, 0), at(sx, 1), at(sx - split, 2));
                let a = at(sx + split, 3).max(at(sx, 3)).max(at(sx - split, 3));
                if flash && a > 0 {
                    px[d..d + 4].copy_from_slice(&[a, a, a, a]);
                } else {
                    px[d..d + 4].copy_from_slice(&[r.min(a), g.min(a), b.min(a), a]);
                }
            }
        }
        y += bh;
    }
}

pub fn frame(b: &Base, rng: &mut Rng, s: f32) -> Vec<u8> {
    let (w, h) = (b.w, b.h);
    let mut out = vec![0u8; w * h * 4];
    let mut shift = vec![0i32; h];
    if rng.f() < 0.18 {
        let y0 = (rng.f() * h as f32) as usize;
        let hh = ((2.0 + rng.f() * 6.0) * s) as usize;
        let off = ((rng.f() - 0.5) * 10.0 * s) as i32;
        for y in y0..(y0 + hh).min(h) {
            shift[y] = off;
        }
    }
    let ca = 0i32; // reference text is crisp: no colour fringe
    let flick = 0.95 + rng.f() * 0.05;
    let line = (3.0 * s).round().max(2.0) as usize;
    for y in 0..h {
        let sh = shift[y];
        let scan = if y % line == line - 1 { 0.86 } else { 1.0 };
        let k = scan * flick;
        for x in 0..w {
            let sx = |d: i32| (x as i32 - sh - d).clamp(0, w as i32 - 1) as usize + y * w;
            let o = (y * w + x) * 4;
            let r = (b.r[sx(ca)] * k).clamp(0.0, 1.0);
            let g = (b.g[sx(0)] * k).clamp(0.0, 1.0);
            let bl = (b.b[sx(-ca)] * k).clamp(0.0, 1.0);
            let a = r.max(g).max(bl).max(b.halo[sx(0)]);
            out[o] = (r.min(a) * 255.0) as u8;
            out[o + 1] = (g.min(a) * 255.0) as u8;
            out[o + 2] = (bl.min(a) * 255.0) as u8;
            out[o + 3] = (a * 255.0) as u8;
        }
    }
    out
}

/// Save one frame as a real transparent PNG (evidence copy of the alert as the owner saw it).
pub fn save_png(b: &Base, path: &std::path::Path, s: f32) {
    let mut rng = Rng::new(7);
    let mut px = frame(b, &mut rng, s);
    for p in px.chunks_exact_mut(4) {
        let a = p[3] as f32 / 255.0;
        if a > 0.0 {
            for c in &mut p[..3] {
                *c = ((*c as f32 / a).min(255.0)) as u8;
            }
        }
    }
    if let Some(img) = image::RgbaImage::from_raw(b.w as u32, b.h as u32, px) {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = img.save(path);
    }
}
