//! Local named pipes (remote clients refused). The engine is the server; the UI is the client.
//! Server pipes get an explicit DACL; clients connect with "identification only" so a fake server cannot impersonate them,
//! and the UI checks which program owns the pipe before trusting it.

use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::os::windows::io::{FromRawHandle, AsRawHandle};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Full pipe path from a short name, e.g. "angel-events" -> \\.\pipe\angel-events
pub fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// SDDL for the service: network logons denied; SYSTEM + Administrators full; signed-in (interactive) users may
/// read + write DATA only (0x12018b, no FILE_CREATE_PIPE_INSTANCE), so a user-level program cannot add a fake
/// instance of ANGEL's pipe to catch the UI's messages.
pub const SDDL_SERVICE: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";

pub struct Server {
    name: Vec<u16>,
    sa: Option<SECURITY_ATTRIBUTES>,
    first: bool,
    max_instances: u32,
}

unsafe impl Send for Server {}

impl Server {
    /// `sddl` None = default security (console/test mode). `max_instances` limits parallel clients.
    pub fn new(name: &str, sddl: Option<&str>, max_instances: u32) -> windows::core::Result<Server> {
        let sa = match sddl {
            Some(s) => {
                let mut psd = PSECURITY_DESCRIPTOR::default();
                let w = wide(s);
                unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(w.as_ptr()), SDDL_REVISION_1, &mut psd, None)? };
                // kept for the life of the process (one per pipe name)
                Some(SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: psd.0, bInheritHandle: false.into() })
            }
            None => None,
        };
        Ok(Server { name: wide(&pipe_path(name)), sa, first: true, max_instances })
    }

    /// Create one pipe instance and wait for a client. The very first instance uses FIRST_PIPE_INSTANCE:
    /// if another program already owns this pipe name (squatting), this fails instead of sharing it.
    pub fn accept(&mut self) -> windows::core::Result<File> {
        let mut open = PIPE_ACCESS_DUPLEX;
        if self.first {
            open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let h = unsafe {
            CreateNamedPipeW(
                PCWSTR(self.name.as_ptr()),
                open,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                self.max_instances,
                64 * 1024,
                64 * 1024,
                0,
                self.sa.as_ref().map(|s| s as *const _),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_invalid() {
            return Err(windows::core::Error::from_thread());
        }
        self.first = false;
        let ok = unsafe { ConnectNamedPipe(h, None) };
        if ok.is_err() && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            let e = windows::core::Error::from_thread();
            drop(unsafe { File::from_raw_handle(h.0 as _) });
            return Err(e);
        }
        Ok(unsafe { File::from_raw_handle(h.0 as _) })
    }
}

/// Connect to an engine pipe (waits up to `wait_ms` if all instances are busy).
pub fn connect(name: &str, wait_ms: u32) -> windows::core::Result<File> {
    let w = wide(&pipe_path(name));
    // keep trying until the deadline: while every slot is busy the server has no waiting instance,
    // and WaitNamedPipe then returns at once, so a fixed number of tries is not enough
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis((wait_ms as u64 * 3).max(2000));
    loop {
        let r = unsafe {
            CreateFileW(
                PCWSTR(w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        match r {
            Ok(h) => return Ok(unsafe { File::from_raw_handle(h.0 as _) }),
            Err(e) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(e);
                }
                let left = (deadline - now).as_millis().min(500) as u32;
                unsafe {
                    let _ = WaitNamedPipeW(PCWSTR(w.as_ptr()), left.max(1));
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn image_of(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = windows::Win32::Foundation::CloseHandle(h);
        r.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Which program is on the server side of this pipe (pid, exe path).
pub fn server_of(f: &File) -> Option<(u32, Option<String>)> {
    let mut pid = 0u32;
    unsafe { GetNamedPipeServerProcessId(HANDLE(f.as_raw_handle() as _), &mut pid).ok()? };
    Some((pid, image_of(pid)))
}

/// Which program is on the client side of this pipe (pid, exe path).
pub fn client_of(f: &File) -> Option<(u32, Option<String>)> {
    let mut pid = 0u32;
    unsafe { GetNamedPipeClientProcessId(HANDLE(f.as_raw_handle() as _), &mut pid).ok()? };
    Some((pid, image_of(pid)))
}

#[derive(Debug)]
pub enum LineError {
    Closed,
    TooLong,
    Io(std::io::Error),
}

/// Read one '\n'-ended line, refusing lines longer than `max` (a flood never fills memory).
pub fn read_line<R: BufRead>(r: &mut R, max: usize) -> Result<Vec<u8>, LineError> {
    let mut out = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Err(LineError::Closed),
            Err(e) => return Err(LineError::Io(e)),
        };
        if buf.is_empty() {
            return if out.is_empty() { Err(LineError::Closed) } else { Ok(out) };
        }
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            if out.len() + i > max {
                return Err(LineError::TooLong);
            }
            out.extend_from_slice(&buf[..i]);
            r.consume(i + 1);
            return Ok(out);
        }
        let n = buf.len();
        if out.len() + n > max {
            return Err(LineError::TooLong);
        }
        out.extend_from_slice(buf);
        r.consume(n);
    }
}

pub fn write_json<W: Write, T: serde::Serialize>(w: &mut W, v: &T) -> std::io::Result<()> {
    let mut b = serde_json::to_vec(v).map_err(std::io::Error::other)?;
    b.push(b'\n');
    w.write_all(&b)?;
    w.flush()
}

/// UI side: send one request on a fresh control connection and read the answer.
pub fn request(name: &str, req: &crate::proto::Request) -> Result<crate::proto::Response, String> {
    let mut f = connect(name, 3000).map_err(|e| format!("ANGEL engine not reachable: {e}"))?;
    write_json(&mut f, req).map_err(|e| e.to_string())?;
    let mut rd = std::io::BufReader::new(f);
    let line = read_line(&mut rd, crate::proto::MAX_REPLY).map_err(|e| format!("{e:?}"))?;
    serde_json::from_slice(&line).map_err(|e| e.to_string())
}

#[allow(dead_code)]
fn _assert_read(_: &dyn Read) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn read_line_caps_and_splits() {
        let data = b"one\ntwo\n".to_vec();
        let mut r = BufReader::new(&data[..]);
        assert_eq!(read_line(&mut r, 100).unwrap(), b"one");
        assert_eq!(read_line(&mut r, 100).unwrap(), b"two");
        assert!(matches!(read_line(&mut r, 100), Err(LineError::Closed)));
        let big = vec![b'a'; 200_000];
        let mut r = BufReader::new(&big[..]);
        assert!(matches!(read_line(&mut r, 1000), Err(LineError::TooLong)));
    }

    #[test]
    fn pipe_roundtrip_and_squat_refused() {
        let name = format!("angel-test-{}", std::process::id());
        let mut srv = Server::new(&name, Some(SDDL_SERVICE), 4).unwrap();
        let n2 = name.clone();
        let t = std::thread::spawn(move || {
            let mut f = connect(&n2, 2000).unwrap();
            let me = std::env::current_exe().unwrap();
            let (pid, img) = server_of(&f).unwrap();
            assert_eq!(pid, std::process::id());
            assert_eq!(img.unwrap().to_lowercase(), me.to_string_lossy().to_lowercase());
            write_json(&mut f, &"hello").unwrap();
            let mut rd = BufReader::new(f);
            read_line(&mut rd, 100).unwrap()
        });
        let mut s = srv.accept().unwrap();
        let mut rd = BufReader::new(s.try_clone().unwrap());
        assert_eq!(read_line(&mut rd, 100).unwrap(), b"\"hello\"");
        assert_eq!(client_of(&s).unwrap().0, std::process::id());
        write_json(&mut s, &"back").unwrap();
        assert_eq!(t.join().unwrap(), b"\"back\"");
        drop(s);
        drop(srv);
    }

    #[test]
    fn squatted_pipe_name_is_refused() {
        // "attacker" owns the name first; ANGEL's first instance must FAIL instead of sharing the name
        let name = format!("angel-test-squat-{}", std::process::id());
        let mut attacker = Server::new(&name, None, 4).unwrap();
        let n2 = name.clone();
        let h = std::thread::spawn(move || attacker.accept().is_ok());
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut angel = Server::new(&name, Some(SDDL_SERVICE), 4).unwrap();
        assert!(angel.accept().is_err(), "pipe name squatting must be refused");
        let _ = connect(&n2, 500); // release the attacker's waiting instance
        assert!(h.join().unwrap());
    }
}
