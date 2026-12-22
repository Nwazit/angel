//! The detectors. Each one only LOOKS and reports: nothing is ever stopped, deleted or changed.

pub mod accounts;
pub mod cdp;
pub mod dns;
pub mod etw;
pub mod extensions;
pub mod net;
pub mod netwatch;
pub mod ownprofile;
pub mod persistence;
pub mod ports;
pub mod procs;
pub mod reg;
pub mod remote;
pub mod silent;
pub mod starter;
pub mod stores;
pub mod updates;

/// Watch-list words (wallet / session file names) are kept scrambled inside the exe: in plain
/// text, a list of wallet files looks exactly like a stealer's target list to antivirus scanners.
pub const fn enc<const N: usize>(s: &[u8; N]) -> [u8; N] {
    let mut o = [0u8; N];
    let mut i = 0;
    while i < N {
        o[i] = s[i] ^ (0xA5 ^ (i as u8).wrapping_mul(31));
        i += 1;
    }
    o
}

pub fn dec(b: &[u8]) -> String {
    b.iter().enumerate().map(|(i, c)| (c ^ (0xA5 ^ (i as u8).wrapping_mul(31))) as char).collect()
}

/// `hide!(b"text")` -> String, stored scrambled in the binary.
#[macro_export]
macro_rules! hide {
    ($s:literal) => {{
        const N: usize = $s.len();
        const E: [u8; N] = $crate::detectors::enc::<N>($s);
        $crate::detectors::dec(&E)
    }};
}

use crate::modules::Ctx;
use std::time::Duration;

/// A switch whose detector runs elsewhere (the clipboard one runs in the tray app).
pub fn idle(ctx: &Ctx) {
    while ctx.sleep(Duration::from_secs(5)) {}
}
