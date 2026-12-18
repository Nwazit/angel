//! Start the ANGEL UI inside the signed-in user's desktop session (the service itself runs in session 0, unseen).

use std::path::Path;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW};
use windows::Win32::System::Threading::{CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Token of the signed-in user: the physical console first, otherwise the active signed-in session
/// (Remote Desktop, fast user switching, Windows Sandbox all sign in through a non-console session).
unsafe fn user_token() -> Result<HANDLE, String> {
    let mut tok = HANDLE::default();
    let con = WTSGetActiveConsoleSessionId();
    if con != 0xFFFF_FFFF && WTSQueryUserToken(con, &mut tok).is_ok() {
        return Ok(tok);
    }
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut n = 0u32;
    WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut n).map_err(|e| format!("list sessions: {e}"))?;
    let mut found = None;
    for s in std::slice::from_raw_parts(list, n as usize) {
        if s.State == WTSActive && s.SessionId != 0 && WTSQueryUserToken(s.SessionId, &mut tok).is_ok() {
            found = Some(tok);
            break;
        }
    }
    WTSFreeMemory(list as *mut _);
    found.ok_or_else(|| "nobody signed in".to_string())
}

pub fn launch_in_user_session(exe: &Path, arg: &str) -> Result<(), String> {
    unsafe {
        let tok = user_token()?;
        let mut env: *mut core::ffi::c_void = std::ptr::null_mut();
        let env_ok = CreateEnvironmentBlock(&mut env, Some(tok), false).is_ok();
        let mut desk = wide("winsta0\\default");
        let si = STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desk.as_mut_ptr()), ..Default::default() };
        let mut cmd = wide(&format!("\"{}\" {arg}", exe.display()));
        let app = wide(&exe.to_string_lossy());
        let mut pi = PROCESS_INFORMATION::default();
        let r = CreateProcessAsUserW(
            Some(tok),
            PCWSTR(app.as_ptr()),
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            if env_ok { Some(env as *const _) } else { None },
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        if env_ok {
            let _ = DestroyEnvironmentBlock(env);
        }
        let _ = CloseHandle(tok);
        r.map_err(|e| format!("start UI: {e}"))?;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(())
    }
}
