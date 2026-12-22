//! The picture of a program (the icon Windows shows for its file), as plain RGBA pixels.

use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, DrawIconEx, DI_NORMAL};

pub const SIZE: usize = 32;

/// 32 x 32 RGBA, not premultiplied. None = the file has gone or has no picture.
pub fn load(path: &str) -> Option<Vec<u8>> {
    let p: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut fi = SHFILEINFOW::default();
        if SHGetFileInfoW(PCWSTR(p.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(0), Some(&mut fi), std::mem::size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON) == 0 || fi.hIcon.is_invalid() {
            return None;
        }
        // drawn once over black and once over white: works for every kind of icon, old ones without alpha too
        let over = |back: u8| -> Option<Vec<u8>> {
            let dc = CreateCompatibleDC(None);
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER { biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32, biWidth: SIZE as i32, biHeight: -(SIZE as i32), biPlanes: 1, biBitCount: 32, biCompression: BI_RGB.0, ..Default::default() };
            let mut bits = std::ptr::null_mut();
            let bmp = CreateDIBSection(Some(dc), &bi, DIB_RGB_COLORS, &mut bits, None, 0);
            let mut out = None;
            if let Ok(bmp) = bmp {
                let old = SelectObject(dc, bmp.into());
                let px = std::slice::from_raw_parts_mut(bits as *mut u8, SIZE * SIZE * 4);
                px.fill(back);
                if DrawIconEx(dc, 0, 0, fi.hIcon, SIZE as i32, SIZE as i32, 0, None, DI_NORMAL).is_ok() {
                    let _ = GdiFlush();
                    out = Some(px.to_vec());
                }
                SelectObject(dc, old);
                let _ = DeleteObject(bmp.into());
            }
            let _ = DeleteDC(dc);
            out
        };
        let two = over(0).zip(over(255));
        let _ = DestroyIcon(fi.hIcon);
        let (b, w) = two?;
        let mut out = vec![0u8; SIZE * SIZE * 4];
        for ((o, b), w) in out.chunks_exact_mut(4).zip(b.chunks_exact(4)).zip(w.chunks_exact(4)) {
            let a = 255 - (w[1] as i32 - b[1] as i32).clamp(0, 255);
            if a > 0 {
                for (k, c) in [(0, 2), (1, 1), (2, 0)] {
                    o[k] = (b[c] as i32 * 255 / a).min(255) as u8;
                }
                o[3] = a as u8;
            }
        }
        out.chunks_exact(4).any(|p| p[3] > 0).then_some(out)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_icons_load() {
        let i = super::load(r"C:\Windows\explorer.exe").expect("explorer has an icon");
        assert!(i.chunks_exact(4).any(|p| p[3] == 255) && i.chunks_exact(4).any(|p| p[3] == 0));
        assert!(super::load(r"C:\nope\nothing.exe").is_none());
    }
}
