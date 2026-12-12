//! 데몬을 OS 서비스로 등록/제어한다.
//! - Windows: 서비스 제어 관리자 (LocalSystem, 자동 시작, 실패 시 재시작)
//! - Linux:   systemd 유닛
//! - macOS:   launchd LaunchDaemon

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum ServiceStatus {
    NotInstalled,
    Stopped,
    Running,
    Other(String),
}

impl ServiceStatus {
    pub fn label(&self) -> String {
        match self {
            Self::NotInstalled => "설치 안 됨".into(),
            Self::Stopped => "중지됨".into(),
            Self::Running => "실행 중".into(),
            Self::Other(s) => s.clone(),
        }
    }
}

pub fn execute(op: &str) -> Result<()> {
    match op {
        "install" => imp::install(),
        "uninstall" => imp::uninstall(),
        "start" => imp::start(),
        "stop" => imp::stop(),
        other => bail!("알 수 없는 service 명령: {other}"),
    }
}

pub fn status() -> ServiceStatus {
    imp::status()
}

pub fn is_admin() -> bool {
    imp::is_admin()
}

#[cfg(windows)]
pub fn windows_dispatch() -> Result<()> {
    imp::dispatch()
}

/// 서비스가 실행할 고정 위치에 현재 실행 파일을 복사한다.
fn install_binary(target: &Path) -> Result<()> {
    let current = std::env::current_exe()?;
    let same = match (current.canonicalize(), target.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        return Ok(());
    }
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // 실행 중인 바이너리를 직접 덮어쓰지 않도록 임시 파일에 복사 후 교체한다.
    let staging = PathBuf::from(format!("{}.new", target.display()));
    if let Err(e) = std::fs::copy(&current, &staging) {
        let _ = std::fs::remove_file(&staging);
        // macOS: root 라도 TCC 가 다운로드·문서·데스크톱 폴더 읽기를 막으면 EPERM(1) 이 난다.
        if cfg!(target_os = "macos") && e.raw_os_error() == Some(1) {
            bail!(
                "실행 파일을 읽을 수 없습니다: {} ({e}). macOS 는 관리자 권한으로도 다운로드·문서·데스크톱 폴더 접근을 막습니다. \
                 실행 파일을 다른 폴더(예: ~/Applications)로 옮긴 뒤 다시 설치하세요",
                current.display()
            );
        }
        bail!(
            "실행 파일 복사 실패: {} → {} ({e})",
            current.display(),
            staging.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // macOS 의 fs::copy 는 clonefile 로 원본 소유자를 그대로 가져온다.
        // root 데몬이 실행할 파일이므로 일반 사용자가 바꿔치기하지 못하게 root:0 으로 고정한다.
        std::os::unix::fs::chown(&staging, Some(0), Some(0))?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&staging, target)?;
    log_info!("실행 파일 설치: {}", target.display());
    Ok(())
}

// ───────────────────────────── Windows ─────────────────────────────
#[cfg(windows)]
mod imp {
    use super::*;
    use crate::daemon;
    use anyhow::Context;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl,
        ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
        ServiceStatus as WinStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const SERVICE_NAME: &str = "LogonAlert";
    /// 감사 정책 "로그온" 하위 범주 (로캘 무관 GUID).
    const LOGON_AUDIT_GUID: &str = "{0CCE9215-69AE-11D9-BED3-505054503030}";

    fn target_path() -> PathBuf {
        let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into());
        PathBuf::from(base)
            .join("LogonAlert")
            .join("logon-alert.exe")
    }

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, access).context("서비스 관리자 연결 실패")
    }

    pub fn is_admin() -> bool {
        ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .is_ok()
    }

    fn service_info() -> ServiceInfo {
        ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: "Logon Alert".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: target_path(),
            launch_arguments: vec![OsString::from("daemon"), OsString::from("--service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        }
    }

    fn wait_for(svc: &Service, want: ServiceState) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if svc.query_status()?.current_state == want {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        bail!("서비스 상태 변경 시간 초과 ({want:?})")
    }

    fn stop_service(svc: &Service) -> Result<()> {
        if svc.query_status()?.current_state != ServiceState::Stopped {
            let _ = svc.stop();
            wait_for(svc, ServiceState::Stopped)?;
        }
        Ok(())
    }

    pub fn install() -> Result<()> {
        let mgr = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG;
        let info = service_info();
        let svc = match mgr.open_service(SERVICE_NAME, access) {
            Ok(svc) => {
                stop_service(&svc)?;
                install_binary(&info.executable_path)?;
                svc.change_config(&info).context("서비스 설정 변경 실패")?;
                svc
            }
            Err(_) => {
                install_binary(&info.executable_path)?;
                mgr.create_service(&info, access)
                    .context("서비스 생성 실패")?
            }
        };
        let _ = svc.set_description("로그인 성공/실패를 감지해 텔레그램으로 알림을 보냅니다.");
        let actions = ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5)
                };
                3
            ]),
        };
        if let Err(e) = svc.update_failure_actions(actions) {
            log_warn!("서비스 재시작 정책 설정 실패: {e}");
        }
        enable_logon_audit();
        svc.start::<&str>(&[]).context("서비스 시작 실패")?;
        log_info!("서비스 설치 및 시작 완료");
        Ok(())
    }

    /// 4624/4625 가 기록되도록 "로그온" 감사(성공/실패)를 켠다.
    fn enable_logon_audit() {
        let sub = format!("/subcategory:{LOGON_AUDIT_GUID}");
        match crate::util::run(
            "auditpol",
            &["/set", &sub, "/success:enable", "/failure:enable"],
        ) {
            Ok(_) => log_info!("로그온 감사 정책(성공/실패) 활성화"),
            Err(e) => log_warn!("감사 정책 설정 실패: {e:#}"),
        }
    }

    pub fn uninstall() -> Result<()> {
        let mgr = manager(ServiceManagerAccess::CONNECT)?;
        let svc = mgr
            .open_service(
                SERVICE_NAME,
                ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
            )
            .context("서비스가 설치되어 있지 않습니다")?;
        stop_service(&svc)?;
        svc.delete().context("서비스 삭제 실패")?;
        log_info!("서비스 제거 완료 (설정 파일은 유지)");
        Ok(())
    }

    pub fn start() -> Result<()> {
        let mgr = manager(ServiceManagerAccess::CONNECT)?;
        let svc = mgr
            .open_service(
                SERVICE_NAME,
                ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )
            .context("서비스가 설치되어 있지 않습니다")?;
        if svc.query_status()?.current_state != ServiceState::Running {
            svc.start::<&str>(&[]).context("서비스 시작 실패")?;
        }
        Ok(())
    }

    pub fn stop() -> Result<()> {
        let mgr = manager(ServiceManagerAccess::CONNECT)?;
        let svc = mgr
            .open_service(
                SERVICE_NAME,
                ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
            )
            .context("서비스가 설치되어 있지 않습니다")?;
        stop_service(&svc)
    }

    pub fn status() -> ServiceStatus {
        let Ok(mgr) = manager(ServiceManagerAccess::CONNECT) else {
            return ServiceStatus::Other("확인 불가".into());
        };
        let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
            return ServiceStatus::NotInstalled;
        };
        match svc.query_status() {
            Ok(s) => match s.current_state {
                ServiceState::Running => ServiceStatus::Running,
                ServiceState::Stopped => ServiceStatus::Stopped,
                other => ServiceStatus::Other(format!("{other:?}")),
            },
            Err(e) => ServiceStatus::Other(e.to_string()),
        }
    }

    define_windows_service!(ffi_service_main, service_main);

    pub fn dispatch() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("서비스 디스패처 시작 실패 (서비스 관리자에서만 실행 가능)")
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            log_error!("서비스 오류: {e:#}");
        }
    }

    fn run_service() -> Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handler = move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_flag.store(true, Ordering::Relaxed);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(SERVICE_NAME, handler)?;
        let status = |state, accept| WinStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ))?;
        let result = daemon::run(stop);
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        result
    }
}

// ───────────────────────────── Linux / macOS 공통 ─────────────────────────────
#[cfg(unix)]
fn is_root() -> bool {
    crate::util::run("id", &["-u"])
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(unix)]
fn require_root() -> Result<()> {
    if !is_root() {
        bail!("root 권한이 필요합니다 (sudo 로 실행하세요)");
    }
    Ok(())
}

#[cfg(unix)]
const UNIX_TARGET: &str = "/usr/local/bin/logon-alert";

// ───────────────────────────── Linux (systemd) ─────────────────────────────
#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use super::*;
    use crate::util::run;

    const UNIT: &str = "logon-alert.service";
    const UNIT_PATH: &str = "/etc/systemd/system/logon-alert.service";

    pub fn is_admin() -> bool {
        is_root()
    }

    fn unit_file() -> String {
        format!(
            "[Unit]
Description=Logon Alert - login success/failure Telegram notifier
After=network-online.target systemd-journald.service
Wants=network-online.target

[Service]
ExecStart={UNIX_TARGET} daemon
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"
        )
    }

    pub fn install() -> Result<()> {
        require_root()?;
        let _ = run("systemctl", &["stop", UNIT]);
        install_binary(Path::new(UNIX_TARGET))?;
        std::fs::write(UNIT_PATH, unit_file())?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", UNIT])?;
        run("systemctl", &["restart", UNIT])?;
        log_info!("systemd 서비스 설치 및 시작 완료");
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        require_root()?;
        let _ = run("systemctl", &["disable", "--now", UNIT]);
        if Path::new(UNIT_PATH).exists() {
            std::fs::remove_file(UNIT_PATH)?;
        }
        run("systemctl", &["daemon-reload"])?;
        log_info!("systemd 서비스 제거 완료 (설정 파일은 유지)");
        Ok(())
    }

    pub fn start() -> Result<()> {
        require_root()?;
        run("systemctl", &["start", UNIT]).map(|_| ())
    }

    pub fn stop() -> Result<()> {
        require_root()?;
        run("systemctl", &["stop", UNIT]).map(|_| ())
    }

    pub fn status() -> ServiceStatus {
        if !Path::new(UNIT_PATH).exists() {
            return ServiceStatus::NotInstalled;
        }
        // is-active 는 비활성일 때 0 이 아닌 코드로 끝나므로 출력만 본다.
        let out = std::process::Command::new("systemctl")
            .args(["is-active", UNIT])
            .output();
        match out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()) {
            Ok(s) if s == "active" => ServiceStatus::Running,
            Ok(s) if s == "inactive" => ServiceStatus::Stopped,
            Ok(s) => ServiceStatus::Other(s),
            Err(e) => ServiceStatus::Other(e.to_string()),
        }
    }
}

// ───────────────────────────── macOS (launchd) ─────────────────────────────
#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use crate::util::run;

    const LABEL: &str = "com.logonalert.daemon";
    const PLIST_PATH: &str = "/Library/LaunchDaemons/com.logonalert.daemon.plist";

    pub fn is_admin() -> bool {
        is_root()
    }

    fn plist() -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{UNIX_TARGET}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/Library/Logs/logon-alert.err</string>
</dict>
</plist>
"#
        )
    }

    fn target() -> String {
        format!("system/{LABEL}")
    }

    pub fn install() -> Result<()> {
        require_root()?;
        let _ = run("launchctl", &["bootout", &target()]);
        install_binary(Path::new(UNIX_TARGET))?;
        std::fs::write(PLIST_PATH, plist())?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(PLIST_PATH, std::fs::Permissions::from_mode(0o644))?;
        }
        let _ = run("launchctl", &["enable", &target()]);
        run("launchctl", &["bootstrap", "system", PLIST_PATH])?;
        log_info!("launchd 데몬 설치 및 시작 완료");
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        require_root()?;
        let _ = run("launchctl", &["bootout", &target()]);
        if Path::new(PLIST_PATH).exists() {
            std::fs::remove_file(PLIST_PATH)?;
        }
        log_info!("launchd 데몬 제거 완료 (설정 파일은 유지)");
        Ok(())
    }

    pub fn start() -> Result<()> {
        require_root()?;
        if !Path::new(PLIST_PATH).exists() {
            bail!("서비스가 설치되어 있지 않습니다");
        }
        if run("launchctl", &["print", &target()]).is_err() {
            run("launchctl", &["bootstrap", "system", PLIST_PATH])?;
        } else {
            run("launchctl", &["kickstart", &target()])?;
        }
        Ok(())
    }

    pub fn stop() -> Result<()> {
        require_root()?;
        // KeepAlive 때문에 kill 로는 다시 뜨므로 언로드한다.
        run("launchctl", &["bootout", &target()]).map(|_| ())
    }

    pub fn status() -> ServiceStatus {
        if !Path::new(PLIST_PATH).exists() {
            return ServiceStatus::NotInstalled;
        }
        match run("launchctl", &["print", &target()]) {
            Ok(out) if out.contains("state = running") => ServiceStatus::Running,
            Ok(_) => ServiceStatus::Other("로드됨 (실행 대기)".into()),
            // 일반 사용자는 system 도메인을 조회하지 못할 수 있다.
            Err(_) if !is_root() => {
                ServiceStatus::Other("설치됨 (상태 확인에 관리자 권한 필요)".into())
            }
            Err(_) => ServiceStatus::Stopped,
        }
    }
}
