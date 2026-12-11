//! 시스템 전역 설정 파일. 데몬(root/SYSTEM)이 읽고, UI 가 관리자 권한으로 쓴다.
//! 봇 토큰이 들어 있으므로 관리자만 읽을 수 있게 권한을 제한한다.

use crate::event::LoginEvent;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub bot_token: String,
    pub chat_id: String,
    /// 알림에 표시할 호스트 이름. 비어 있으면 시스템 호스트 이름.
    pub host_label: String,
    pub notify_success: bool,
    pub notify_failure: bool,
    pub notify_daemon_start: bool,
    /// 같은 사용자/출처의 실패 알림을 이 시간(초) 동안 한 번만 보낸다. 0 이면 억제하지 않음.
    pub failure_cooldown_secs: u64,
    /// 알림에서 제외할 사용자 (대소문자 무시).
    pub ignore_users: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bot_token: String::new(),
            chat_id: String::new(),
            host_label: String::new(),
            notify_success: true,
            notify_failure: true,
            notify_daemon_start: true,
            failure_cooldown_secs: 60,
            ignore_users: Vec::new(),
        }
    }
}

impl Config {
    pub fn is_ready(&self) -> bool {
        !self.bot_token.trim().is_empty() && !self.chat_id.trim().is_empty()
    }

    pub fn host(&self) -> String {
        let label = self.host_label.trim();
        if label.is_empty() {
            gethostname::gethostname().to_string_lossy().into_owned()
        } else {
            label.to_string()
        }
    }

    /// 이 이벤트를 알림으로 보낼지.
    pub fn wants(&self, ev: &LoginEvent) -> bool {
        use crate::event::Outcome::*;
        let enabled = match ev.outcome {
            Success => self.notify_success,
            Failure => self.notify_failure,
        };
        if !enabled {
            return false;
        }
        let user = ev.user.to_lowercase();
        let short = user.rsplit('\\').next().unwrap_or(&user).to_string();
        !self.ignore_users.iter().any(|u| {
            let u = u.trim().to_lowercase();
            !u.is_empty() && (u == user || u == short)
        })
    }
}

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
        PathBuf::from(base).join("LogonAlert")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/LogonAlert")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        PathBuf::from("/etc/logon-alert")
    }
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn log_path() -> PathBuf {
    #[cfg(windows)]
    {
        config_dir().join("logon-alert.log")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Logs/logon-alert.log")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        PathBuf::from("/var/log/logon-alert.log")
    }
}

pub enum LoadError {
    /// 권한 부족 (관리자 권한으로 다시 읽어야 함)
    Denied,
    Other(String),
}

/// 설정 파일을 읽는다. 파일이 없으면 Ok(None).
pub fn try_load(path: &Path) -> Result<Option<Config>, LoadError> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| LoadError::Other(format!("설정 파일 형식 오류: {e}"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(LoadError::Denied),
        Err(e) => Err(LoadError::Other(e.to_string())),
    }
}

/// 파일이 없으면 기본값.
pub fn load_from(path: &Path) -> Result<Config> {
    match try_load(path) {
        Ok(cfg) => Ok(cfg.unwrap_or_default()),
        Err(LoadError::Denied) => anyhow::bail!("{} 읽기 권한이 없습니다", path.display()),
        Err(LoadError::Other(e)) => anyhow::bail!("{e}"),
    }
}

pub fn load() -> Result<Config> {
    load_from(&config_path())
}

/// 시스템 설정 파일에 저장한다 (관리자 권한 필요).
pub fn save_system(cfg: &Config) -> Result<()> {
    let path = config_path();
    let dir = config_dir();
    fs::create_dir_all(&dir).with_context(|| format!("{} 생성 실패", dir.display()))?;

    let json = serde_json::to_string_pretty(cfg)?;
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("{} 쓰기 실패", tmp.display()))?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &path).with_context(|| format!("{} 저장 실패", path.display()))?;

    #[cfg(windows)]
    restrict_acl(&path);
    log_info!("설정 저장: {}", path.display());
    Ok(())
}

/// SYSTEM 과 Administrators 만 접근하도록 ACL 을 제한한다.
#[cfg(windows)]
fn restrict_acl(path: &Path) {
    let p = path.to_string_lossy();
    if let Err(e) = crate::util::run(
        "icacls",
        &[
            &p,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",
            "*S-1-5-32-544:(F)",
        ],
    ) {
        log_warn!("설정 파일 권한 제한 실패: {e:#}");
    }
}

/// `config export`: 시스템 설정을 지정 파일에 쓴다.
/// 기존 파일은 소유자를 유지하도록 생성하지 않고 덮어쓴다 (UI 가 미리 만든 임시 파일).
pub fn export_to(target: &Path) -> Result<()> {
    let cfg = load()?;
    let json = serde_json::to_string_pretty(&cfg)?;
    let file = match OpenOptions::new().write(true).truncate(true).open(target) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::File::create(target)?,
        Err(e) => return Err(e).with_context(|| format!("{} 열기 실패", target.display())),
    };
    let mut file = file;
    file.write_all(json.as_bytes())?;
    Ok(())
}

/// `config import`: 파일의 설정을 검증 후 시스템 설정으로 저장한다.
pub fn import_from(source: &Path) -> Result<()> {
    let text =
        fs::read_to_string(source).with_context(|| format!("{} 읽기 실패", source.display()))?;
    let cfg: Config = serde_json::from_str(&text).context("설정 형식 오류")?;
    save_system(&cfg)
}

/// UI 와 권한 상승 프로세스가 주고받는 임시 파일을 현재 사용자 소유로 만든다.
pub fn new_temp_file() -> io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path =
        std::env::temp_dir().join(format!("logon-alert-{}-{nanos}.json", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&path)?;
    Ok(path)
}
