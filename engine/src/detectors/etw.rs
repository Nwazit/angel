//! Live process-start events from the Windows kernel (ETW, private "system logger" session).
//! Every start arrives with its full command line, so even a process that lives 50 ms is seen.
//! Read-only: ANGEL only listens. Needs admin / SYSTEM; if the session can not start the caller
//! falls back to polling.

use std::sync::mpsc::{channel, Receiver, Sender};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows::Win32::System::Diagnostics::Etw::*;

#[derive(Clone, Debug)]
pub struct Start {
    pub pid: u32,
    pub ppid: u32,
    /// the process that REALLY made it (a program can lie about its parent, not about this). 0 = unknown
    pub creator: u32,
    pub image: String,
    pub cmd: String,
}

const NAME: &str = "ANGEL-ProcessWatch";

fn props(name: &[u16]) -> Vec<u64> {
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2 + 16;
    vec![0u64; size / 8 + 1]
}

fn stop_session(name: &[u16]) {
    unsafe {
        let mut buf = props(name);
        let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*p).Wnode.BufferSize = (buf.len() * 8) as u32;
        (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let _ = ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, PCWSTR(name.as_ptr()), p, EVENT_TRACE_CONTROL_STOP);
    }
}

/// Stop sessions left behind by an ANGEL engine that died (their process id is gone).
/// Only a few system-logger sessions may exist at once, so leaks must not pile up.
fn clean_leftovers() {
    unsafe {
        const N: usize = 64;
        let mut bufs: Vec<Vec<u64>> = (0..N).map(|_| vec![0u64; (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2048) / 8]).collect();
        let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = bufs
            .iter_mut()
            .map(|b| {
                let p = b.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
                (*p).Wnode.BufferSize = (b.len() * 8) as u32;
                (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
                (*p).LogFileNameOffset = (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 1024) as u32;
                p
            })
            .collect();
        let mut count = 0u32;
        if QueryAllTracesW(&mut ptrs, &mut count).0 != 0 {
            return;
        }
        for &p in ptrs.iter().take(count as usize) {
            let np = (p as *const u8).add((*p).LoggerNameOffset as usize) as *const u16;
            let mut len = 0;
            while len < 512 && *np.add(len) != 0 {
                len += 1;
            }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(np, len));
            let Some(pid) = name.strip_prefix(NAME).and_then(|r| r.strip_prefix('-')).and_then(|r| r.parse::<u32>().ok()) else { continue };
            if crate::detectors::procs::snapshot().contains_key(&pid) {
                continue;
            }
            let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            stop_session(&w);
        }
    }
}

/// Parse a kernel Process/Start event (Process_V3/V4 layout).
pub fn parse(data: &[u8], ptr: usize, version: u8) -> Option<Start> {
    let rd32 = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let mut o = ptr; // UniqueProcessKey
    let pid = rd32(o)?;
    let ppid = rd32(o + 4)?;
    o += 4 + 4 + 4 + 4; // ProcessId, ParentId, SessionId, ExitStatus
    o += ptr; // DirectoryTableBase
    if version >= 4 {
        o += 4; // Flags
    }
    // UserSID: TOKEN_USER (two pointers) + SID, or 4 zero bytes when absent
    if rd32(o)? == 0 {
        o += 4;
    } else {
        o += 2 * ptr;
        let subs = *data.get(o + 1)? as usize;
        o += 8 + 4 * subs;
    }
    let img_end = o + data.get(o..)?.iter().position(|&b| b == 0)?;
    let image = String::from_utf8_lossy(&data[o..img_end]).to_string();
    o = img_end + 1;
    let words: Vec<u16> = data.get(o..)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
    Some(Start { pid, ppid, creator: 0, image, cmd: String::from_utf16_lossy(&words) })
}

unsafe extern "system" fn on_event(r: *mut EVENT_RECORD) {
    let r = &*r;
    if r.EventHeader.ProviderId != ProcessGuid || r.EventHeader.EventDescriptor.Opcode != 1 || r.UserContext.is_null() || r.UserData.is_null() {
        return;
    }
    let tx = &*(r.UserContext as *const Sender<Start>);
    let ptr = if r.EventHeader.Flags as u32 & EVENT_HEADER_FLAG_64_BIT_HEADER != 0 { 8 } else { 4 };
    let data = std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize);
    if let Some(mut s) = parse(data, ptr, r.EventHeader.EventDescriptor.Version) {
        s.creator = if r.EventHeader.ProcessId == u32::MAX { 0 } else { r.EventHeader.ProcessId };
        let _ = tx.send(s);
    }
}

pub struct Watch {
    name: Vec<u16>,
    trace: u64,
}

impl Drop for Watch {
    fn drop(&mut self) {
        stop_session(&self.name); // ends ProcessTrace in the reader thread
        unsafe {
            let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: self.trace });
        }
    }
}

/// Start listening. None = not allowed / not supported (use polling instead).
pub fn start() -> Option<(Watch, Receiver<Start>)> {
    clean_leftovers();
    // one session per engine process (tests run several engines side by side)
    let name: Vec<u16> = format!("{NAME}-{}", std::process::id()).encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut buf = props(&name);
        let fill = |buf: &mut Vec<u64>| {
            buf.iter_mut().for_each(|x| *x = 0);
            let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*p).Wnode.BufferSize = (buf.len() * 8) as u32;
            (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*p).Wnode.ClientContext = 1;
            (*p).Wnode.Guid = GUID::from_u128(0x5a2c1e7d_9b1f_4c3e_8a61_0b7e00000000 | std::process::id() as u128);
            (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
            (*p).EnableFlags = EVENT_TRACE_FLAG_PROCESS;
            (*p).FlushTimer = 1;
            (*p).BufferSize = 16;
            (*p).MinimumBuffers = 2;
            (*p).MaximumBuffers = 8;
            (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            p
        };
        let mut h = CONTROLTRACE_HANDLE::default();
        let mut r = StartTraceW(&mut h, PCWSTR(name.as_ptr()), fill(&mut buf));
        if r == ERROR_ALREADY_EXISTS {
            stop_session(&name); // left over from a crash
            r = StartTraceW(&mut h, PCWSTR(name.as_ptr()), fill(&mut buf));
        }
        if r.0 != 0 {
            return None;
        }
        let (tx, rx) = channel::<Start>();
        let ctx = Box::into_raw(Box::new(tx)); // owned by the reader thread
        let mut lf = EVENT_TRACE_LOGFILEW::default();
        let mut lname = name.clone();
        lf.LoggerName = PWSTR(lname.as_mut_ptr());
        lf.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.Anonymous2.EventRecordCallback = Some(on_event);
        lf.Context = ctx as *mut _;
        let t = OpenTraceW(&mut lf);
        if t.Value == u64::MAX {
            stop_session(&name);
            drop(Box::from_raw(ctx));
            return None;
        }
        let tv = t.Value;
        let ctxp = ctx as usize;
        std::thread::Builder::new()
            .name("etw-proc".into())
            .spawn(move || {
                let _ = ProcessTrace(&[PROCESSTRACE_HANDLE { Value: tv }], None, None);
                drop(Box::from_raw(ctxp as *mut Sender<Start>));
            })
            .ok()?;
        Some((Watch { name, trace: tv }, rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn short_lived_process_is_seen_with_its_command_line() {
        let Some((w, rx)) = start() else {
            eprintln!("ETW not available here (needs admin): skipped");
            return;
        };
        std::thread::sleep(Duration::from_millis(300));
        // cmd /c exit lives a few milliseconds
        let c = std::process::Command::new("cmd.exe").args(["/c", "exit", "angel-etw-probe"]).spawn().unwrap();
        let pid = c.id();
        let mut got = None;
        let until = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < until {
            if let Ok(s) = rx.recv_timeout(Duration::from_millis(200)) {
                if s.pid == pid {
                    got = Some(s);
                    break;
                }
            }
        }
        drop(w);
        let s = got.expect("start event");
        assert!(s.image.eq_ignore_ascii_case("cmd.exe"), "{s:?}");
        assert!(s.cmd.contains("angel-etw-probe"), "{s:?}");
        assert_eq!(s.ppid, std::process::id());
        assert_eq!(s.creator, std::process::id());
    }
}
