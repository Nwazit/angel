//! Windows service mode: install / uninstall, the service itself, the watchdog, and starting the UI
//! in the signed-in user's session. All of this needs admin rights, so it is tested in the sandbox only.

use crate::engine::{self, Opts, Shared};
use angel_core::alert::{Alert, Category, Severity};
use angel_core::gate::{Gate, Policy};
use angel_core::SERVICE_NAME;
use std::ffi::OsString;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const NO_WINDOW: u32 = 0x0800_0000;
pub const TASK_NAME: &str = r"\ANGEL\Watchdog";
/// Service object rights: SYSTEM all; Administrators may only look at it and START it (not stop, change or delete it);
/// signed-in users may look.
const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
const SERVICE_SDDL_DEFAULT: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

pub fn install_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())).join("ANGEL")
}
pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("ANGEL")
}
fn marker() -> PathBuf {
    install_dir().join("angel.installed")
}

/// TEMPORARY (owner 2026-12-18): no owner gate - ANGEL opens, stops and is removed with no password.
/// The engine says so in its status (open=true) and every screen follows it. Set to false for the
/// final version to bring the password back.
pub const OPEN: bool = true;

pub fn service_opts() -> Opts {
    Opts {
        data: data_dir(),
        pipe_prefix: "angel".into(),
        secure_pipes: true,
        policy: Policy::default(),
        ui_path: Some(install_dir().join("angel-ui.exe")),
        test_hooks: false,
        install_marker: Some(marker()),
        open: OPEN,
    }
}

fn run_quiet(exe: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(exe).args(args).creation_flags(NO_WINDOW).output().map_err(|e| format!("{exe}: {e}"))?;
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    if o.status.success() {
        Ok(out)
    } else {
        Err(format!("{exe} {}: {}", args.join(" "), out.trim()))
    }
}

// ---------------------------------------------------------------- service

define_windows_service!(ffi_service_main, service_main);

pub fn dispatch() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        let _ = std::fs::write(data_dir().join("service-error.txt"), e);
        std::process::exit(1); // non-zero = SCM restarts us
    }
}

fn run_service() -> Result<(), String> {
    let sh = Shared::new(service_opts()).map_err(|e| e.to_string())?;
    // Keep the data folder (the hidden history store) out of sight on EVERY start. The swap-in-place
    // auto-update doesn't re-run the installer, so the running service (SYSTEM owns the folder) hides
    // it itself — an existing install becomes hidden on its next restart, no reinstall needed.
    let _ = run_quiet("attrib.exe", &["+h", "+s", &data_dir().display().to_string()]);
    let sh_h = sh.clone();
    let handler = move |c| match c {
        ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            sh_h.request_stop();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented, // STOP from outside is refused: only the owner, through the gate
    };
    let status = service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let set = |state, code: u32| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running { ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });
    };
    set(ServiceState::Running, 0);
    sh.take_pending();
    let g = sh.clone();
    std::thread::Builder::new().name("guardian".into()).spawn(move || guardian(g)).ok();
    let r = engine::run(sh.clone(), || {});
    let by_owner = sh.owner_stop.load(Ordering::SeqCst);
    sh.mark_clean_exit(by_owner);
    if sh.uninstall.load(Ordering::SeqCst) {
        uninstall_cleanup();
    }
    set(ServiceState::Stopped, if r.is_ok() { 0 } else { 1 });
    r
}

/// Every few seconds: keep the UI alive in the user's session; every minute: make sure the watchdog task exists.
fn guardian(sh: Arc<Shared>) {
    let ui = install_dir().join("angel-ui.exe");
    let mut launches: Vec<Instant> = vec![];
    let mut last_task_check = Instant::now() - Duration::from_secs(3600);
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(5));
        if sh.stop.load(Ordering::SeqCst) {
            break;
        }
        let connected = sh.ui_connected.load(Ordering::SeqCst);
        let quiet = sh.ui_last_seen.lock().unwrap_or_else(|e| e.into_inner()).map(|t| t.elapsed() > Duration::from_secs(20)).unwrap_or(true);
        if !connected && quiet {
            launches.retain(|t| t.elapsed() < Duration::from_secs(120));
            if launches.len() < 3 && crate::session::launch_in_user_session(&ui, "tray").is_ok() {
                launches.push(Instant::now());
            }
        }
        if last_task_check.elapsed() > Duration::from_secs(60) {
            last_task_check = Instant::now();
            if run_quiet("schtasks.exe", &["/Query", "/TN", TASK_NAME]).is_err() {
                let fixed = create_watchdog_task().is_ok();
                sh.emit(
                    Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's watchdog task was deleted")
                        .detail(if fixed { "Someone removed the task that brings ANGEL back if it is killed. ANGEL put it back." } else { "Someone removed the task that brings ANGEL back if it is killed, and it could not be restored." }),
                );
            }
        }
    }
}

// ---------------------------------------------------------------- watchdog (scheduled task, SYSTEM, every minute)

pub fn watchdog() -> Result<(), String> {
    if !marker().exists() {
        return Ok(()); // not installed (or uninstalled)
    }
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(|e| e.to_string())?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START) {
        Ok(svc) => {
            let st = svc.query_status().map_err(|e| e.to_string())?;
            if st.current_state == ServiceState::Stopped && !owner_stopped() {
                svc.start::<&str>(&[]).map_err(|e| e.to_string())?;
            }
        }
        Err(_) => {
            // the service itself was deleted: put it back and leave an alert for the engine
            create_service(&install_dir().join("angel-engine.exe"))?;
            add_pending(Alert::new(Category::AgentTamper, Severity::Critical, "ANGEL's service was deleted")
                .detail("Someone removed the ANGEL Windows service to stop it for good. The watchdog restored it."));
            let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::START).map_err(|e| e.to_string())?;
            svc.start::<&str>(&[]).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn owner_stopped() -> bool {
    let d = data_dir();
    let key = match std::fs::read(d.join("secret.key")) {
        Ok(k) => k,
        Err(_) => return false,
    };
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&key);
    h.update(b"|owner-stop");
    std::fs::read_to_string(d.join("owner_stop.flag")).map(|s| s.trim() == hex::encode(h.finalize())).unwrap_or(false)
}

fn add_pending(a: Alert) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir().join("pending_alerts.jsonl")) {
        let _ = writeln!(f, "{}", serde_json::to_string(&a).unwrap_or_default());
    }
}

// ---------------------------------------------------------------- update (installed service)

/// Apply a verified update when ANGEL is the installed Windows service, then restart it — no PowerShell
/// relauncher (that is only the console/test path). Because the service runs as SYSTEM it owns the
/// install folder, so it swaps its own binaries in place (a running .exe can be renamed but not
/// overwritten, the same trick the installer uses), stops the old UI so the guardian brings up the new
/// one, marks a clean stop so the restart is NOT mistaken for tampering, then exits non-zero. The
/// Service Control Manager's failure-action (Restart) brings the NEW engine straight back up, with the
/// watchdog task as a one-minute backup. Returns only on failure (on success the process has exited).
pub fn apply_update_and_restart(sh: &Shared, zip: &Path) -> Result<(), String> {
    let inst = install_dir();
    let stage = data_dir().join("update-stage");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).map_err(|e| format!("stage folder: {e}"))?;
    // Windows ships bsdtar at System32\tar.exe, which extracts a .zip with no extra tools or PowerShell.
    // Use its full path: a GNU tar earlier on PATH (e.g. Git's) cannot read a zip.
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\tar.exe");
    run_quiet(&tar.to_string_lossy(), &["-xf", &zip.to_string_lossy(), "-C", &stage.to_string_lossy()])?;
    for f in ["angel-engine.exe", "angel-ui.exe"] {
        let newf = stage.join(f);
        if !newf.exists() {
            return Err(format!("update package is missing {f}"));
        }
        let dst = inst.join(f);
        let old = inst.join(format!("{f}.old-{}", std::process::id()));
        let _ = std::fs::remove_file(&old);
        if dst.exists() {
            // the running engine/UI exe is locked against overwrite but may be renamed aside
            std::fs::rename(&dst, &old).map_err(|e| format!("set aside {f}: {e}"))?;
        }
        if std::fs::rename(&newf, &dst).is_err() {
            std::fs::copy(&newf, &dst).map_err(|e| format!("install {f}: {e}"))?;
        }
    }
    // new files take the install folder's locked-down rights (SYSTEM full, others read+run)
    let inside = format!("{}\\*", inst.to_string_lossy().trim_end_matches('\\'));
    let _ = run_quiet("icacls.exe", &[&inside, "/reset", "/T", "/Q"]);
    let _ = std::fs::remove_dir_all(&stage);
    // stop the old UI so the guardian in the restarted engine launches the NEW tray in the user session
    let _ = run_quiet("taskkill.exe", &["/F", "/IM", "angel-ui.exe"]);
    // Mark a clean stop: this removes running.flag, so the restarted engine does NOT raise the
    // "stopped without your password" tamper alert for what is really our own planned restart.
    sh.mark_clean_exit(false);
    // Non-zero exit -> SCM failure-action restarts the service, now running the NEW angel-engine.exe.
    std::thread::sleep(Duration::from_millis(400));
    std::process::exit(1);
}

// ---------------------------------------------------------------- install / uninstall

/// windows-service error with the step name and the real Windows error underneath (e.g. code 1053).
fn we(step: &'static str) -> impl Fn(windows_service::Error) -> String {
    move |e| match std::error::Error::source(&e) {
        Some(src) => format!("{step}: {e} ({src})"),
        None => format!("{step}: {e}"),
    }
}

fn create_service(exe: &Path) -> Result<(), String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(we("open service manager"))?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "ANGEL Security Agent".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS).map_err(we("create service"))?;
    let _ = svc.set_description("ANGEL watches for backdoors, remote access, clipboard hijack and more. Alerts only, never deletes.");
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(2) }; 3]),
    })
    .map_err(we("set restart-on-failure"))?;
    let _ = svc.set_failure_actions_on_non_crash_failures(true);
    drop(svc);
    run_quiet("sc.exe", &["sdset", SERVICE_NAME, SERVICE_SDDL])?;
    Ok(())
}

fn create_watchdog_task() -> Result<(), String> {
    let tr = format!("\"{}\" watchdog", install_dir().join("angel-engine.exe").display());
    run_quiet("schtasks.exe", &["/Create", "/TN", TASK_NAME, "/SC", "MINUTE", "/MO", "1", "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", &tr, "/F"]).map(|_| ())
}

fn lock_acl(dir: &Path, users_read: bool) -> Result<(), String> {
    let d = dir.to_string_lossy().to_string();
    // 1) the folder itself gets EXACTLY this permission list, sealed (P = nothing inherited from above).
    //    Editing it piece by piece with icacls left an extra "Administrators: Full" on the folder
    //    (ProgramData's creator-owner rule): an admin could still create config.json - sandbox test.
    //    SYSTEM full; Administrators (and Users for the program folder) read + run only.
    let sddl = if users_read {
        "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)"
    } else {
        "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)"
    };
    set_dacl(dir, sddl)?;
    // 2) everything inside takes exactly the folder's rights. (Running step 1 with /T on the files
    //    left them with an EMPTY permission list: even SYSTEM could not run the engine - sandbox test.)
    let inside = format!("{}\\*", d.trim_end_matches('\\'));
    run_quiet("icacls.exe", &[&inside, "/reset", "/T", "/Q"]).map(|_| ())
}

/// Replace a file's / folder's whole permission list (DACL) with the one in `sddl`.
fn set_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (ws, wp) = (w(sddl), w(&path.to_string_lossy()));
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(ws.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| format!("permissions text: {e}"))?;
        let ok = SetFileSecurityW(PCWSTR(wp.as_ptr()), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        if ok.as_bool() {
            Ok(())
        } else {
            Err(format!("lock {}: {}", path.display(), std::io::Error::last_os_error()))
        }
    }
}

fn unlock_acl(dir: &Path) {
    let d = dir.to_string_lossy().to_string();
    let _ = run_quiet("icacls.exe", &[&d, "/grant", "*S-1-5-32-544:(OI)(CI)F", "/T", "/Q"]);
}

pub fn is_admin() -> bool {
    run_quiet("net.exe", &["session"]).is_ok()
}

pub struct InstallArgs {
    pub password: String,
}

/// ANGEL is already here and the setup was run again (repair / newer version). An engine without a gate
/// is asked to remove itself, exactly like "Remove ANGEL", and the install goes on; its history stays.
/// An ANGEL that has a password is never touched from here: only its owner can remove it.
fn replace_open_install() -> Result<(), String> {
    use angel_core::pipe::request;
    use angel_core::proto::{Request, Response};
    println!("ANGEL is already installed. Replacing it (its history is kept)...");
    let t0 = Instant::now();
    loop {
        match request("angel-control", &Request::Status) {
            Ok(Response::Status(s)) if s.open => break,
            Ok(Response::Status(_)) => return Err("an ANGEL with a password is already installed. Remove it first with its own password (Start menu > Remove ANGEL), then run this again".into()),
            _ if t0.elapsed() > Duration::from_secs(20) => return Err("ANGEL is already installed but does not answer. Restart the PC and run this again".into()),
            _ => std::thread::sleep(Duration::from_millis(500)),
        }
    }
    match request("angel-control", &Request::Shutdown { token: "open".into(), uninstall: true, recovery_key: String::new() })? {
        Response::Ok => {}
        r => return Err(format!("the installed ANGEL refused to be replaced: {r:?}")),
    }
    let t0 = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let gone = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map(|m| m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_err())
            .unwrap_or(false);
        if gone {
            break;
        }
        if t0.elapsed() > Duration::from_secs(40) {
            return Err("the old ANGEL is still closing. Restart the PC and run this again".into());
        }
    }
    // the old tray would keep the new one from starting
    let _ = run_quiet("taskkill.exe", &["/F", "/IM", "angel-ui.exe"]);
    Ok(())
}

/// Install: copy files, owner password + recovery key, lock folders, service + watchdog, start.
pub fn install(a: InstallArgs) -> Result<(), String> {
    if !is_admin() {
        return Err("run this from an Administrator terminal".into());
    }
    if let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        if m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_ok() {
            drop(m);
            replace_open_install()?;
        }
    }
    let src = std::env::current_exe().map_err(|e| e.to_string())?;
    let src_dir = src.parent().unwrap();
    let inst = install_dir();
    let data = data_dir();
    std::fs::create_dir_all(&inst).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    for f in ["angel-engine.exe", "angel-ui.exe"] {
        let dst = inst.join(f);
        if std::fs::copy(src_dir.join(f), &dst).is_err() {
            // an old copy is still running (e.g. a Settings window left open): Windows lets a running
            // program be renamed, so move it aside and put the new one in its place
            let old = inst.join(format!("{f}.old-{}", std::process::id()));
            std::fs::rename(&dst, &old).map_err(|e| format!("replace {f}: {e}"))?;
            std::fs::copy(src_dir.join(f), &dst).map_err(|e| format!("copy {f}: {e}"))?;
        }
    }
    // left-overs from earlier replacements (deleted once nothing uses them any more)
    if let Ok(rd) = std::fs::read_dir(&inst) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().contains(".exe.old-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    // Hidden, persistent history store. ANGEL's saved log (alerts + scan findings) is never deleted
    // on uninstall, so to make it survive a reinstall we must KEEP the existing secret.key — the log
    // is signed with it and a fresh key would make the old log fail to verify and be set aside. Only
    // mint a new key on a truly first install (no key on disk). Also hide the data folder from view.
    let _ = run_quiet("attrib.exe", &["+h", "+s", &data.display().to_string()]);
    let key: [u8; 32] = match std::fs::read(data.join("secret.key")) {
        Ok(k) if k.len() == 32 => {
            let mut a = [0u8; 32];
            a.copy_from_slice(&k);
            a // reinstall: reuse the old key so the kept alert/scan log still verifies
        }
        _ => {
            let k: [u8; 32] = rand::random();
            angel_core::write_atomic(&data.join("secret.key"), &k).map_err(|e| e.to_string())?;
            k
        }
    };
    // Keyless (owner): the password alone controls, stops and removes ANGEL. No recovery key is
    // generated, written or shown.
    Gate::setup(&data.join("auth.json"), &key, &a.password, Policy::default()).map_err(|e| format!("{e:?}"))?;
    std::fs::write(marker(), b"installed").map_err(|e| e.to_string())?;
    lock_acl(&data, false)?;
    lock_acl(&inst, true)?;
    create_service(&inst.join("angel-engine.exe"))?;
    create_watchdog_task()?;
    add_to_windows(&inst); // Start menu + "Installed apps" (a failure here does not stop the guard)
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(we("open service manager"))?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::START).map_err(we("open service"))?;
    svc.start::<&str>(&[]).map_err(we("start service"))?;
    // say "running" only when the guard really answers
    let t0 = Instant::now();
    while angel_core::pipe::request("angel-control", &angel_core::proto::Request::Status).is_err() {
        if t0.elapsed() > Duration::from_secs(60) {
            let why = std::fs::read_to_string(data.join("service-error.txt")).unwrap_or_default();
            return Err(format!("the files are installed but the guard does not answer. An antivirus may be blocking angel-engine.exe. {why}"));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

const UNINSTALL_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ANGEL";

fn start_menu_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join(r"Microsoft\Windows\Start Menu\Programs\ANGEL")
}
/// All-users desktop (so the ANGEL shortcut shows for whoever signs in).
fn public_desktop() -> PathBuf {
    PathBuf::from(std::env::var("PUBLIC").unwrap_or_else(|_| r"C:\Users\Public".into())).join("Desktop")
}

/// Start menu shortcuts (all users) and the entry in Settings > Apps > Installed apps.
fn add_to_windows(inst: &Path) {
    let ui = inst.join("angel-ui.exe");
    let eng = inst.join("angel-engine.exe");
    let sm = start_menu_dir();
    let _ = std::fs::create_dir_all(&sm);
    let desk = public_desktop();
    let ps = format!(
        "$w=New-Object -ComObject WScript.Shell;\
         $s=$w.CreateShortcut('{a}');$s.TargetPath='{ui}';$s.Arguments='panel';$s.IconLocation='{ui},0';$s.Description='ANGEL settings';$s.Save();\
         $s=$w.CreateShortcut('{c}');$s.TargetPath='{ui}';$s.Arguments='panel';$s.IconLocation='{ui},0';$s.Description='ANGEL settings';$s.Save();\
         $s=$w.CreateShortcut('{b}');$s.TargetPath='{eng}';$s.Arguments='uninstall --pause';$s.IconLocation='{ui},0';$s.Description='Remove ANGEL';$s.Save()",
        a = sm.join("ANGEL.lnk").display(),
        b = sm.join("Remove ANGEL.lnk").display(),
        c = desk.join("ANGEL.lnk").display(),
        ui = ui.display(),
        eng = eng.display()
    );
    let _ = run_quiet("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &ps]);
    let un = format!("\"{}\" uninstall --pause", eng.display());
    let icon = format!("{},0", ui.display());
    let loc = inst.display().to_string();
    for (name, kind, val) in [
        ("DisplayName", "REG_SZ", "ANGEL"),
        ("DisplayVersion", "REG_SZ", angel_core::VERSION),
        ("Publisher", "REG_SZ", "ANGEL"),
        ("DisplayIcon", "REG_SZ", icon.as_str()),
        ("InstallLocation", "REG_SZ", loc.as_str()),
        ("UninstallString", "REG_SZ", un.as_str()),
        ("NoModify", "REG_DWORD", "1"),
        ("NoRepair", "REG_DWORD", "1"),
    ] {
        let _ = run_quiet("reg.exe", &["add", UNINSTALL_KEY, "/v", name, "/t", kind, "/d", val, "/f"]);
    }
}

fn remove_from_windows() {
    let _ = std::fs::remove_dir_all(start_menu_dir());
    let _ = std::fs::remove_file(public_desktop().join("ANGEL.lnk"));
    let _ = run_quiet("reg.exe", &["delete", UNINSTALL_KEY, "/f"]);
}

/// Runs inside the service (SYSTEM) after the owner asked to uninstall with the password.
/// Nothing ANGEL wrote is deleted (the log stays); only the locks, the task and the service go.
fn uninstall_cleanup() {
    remove_from_windows();
    let _ = run_quiet("schtasks.exe", &["/Delete", "/TN", TASK_NAME, "/F"]);
    let _ = std::fs::remove_file(marker());
    let _ = run_quiet("sc.exe", &["sdset", SERVICE_NAME, SERVICE_SDDL_DEFAULT]);
    let _ = run_quiet("sc.exe", &["delete", SERVICE_NAME]);
    unlock_acl(&install_dir());
    unlock_acl(&data_dir());
}
