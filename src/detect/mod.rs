//! OS 별 로그인 이벤트 감지기.
//!
//! - Windows: 보안 이벤트 로그 4624(성공) / 4625(실패)
//! - Linux:   systemd journal (auth/authpriv) 또는 /var/log/auth.log, /var/log/secure
//! - macOS:   통합 로그 `log stream` (sshd, loginwindow, authd, opendirectoryd)

use crate::event::LoginEvent;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;
use std::sync::Arc;

// 파서는 모든 OS 에서 컴파일해 테스트한다.
#[allow(dead_code)]
pub mod unixlog;
#[allow(dead_code)]
pub mod winevent;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub type Tx = Sender<LoginEvent>;

/// 감지 루프. 정상 종료(stop) 시 Ok, 소스가 끊기면 Err 를 돌려주고 데몬이 재시작한다.
pub fn run(tx: Tx, stop: Arc<AtomicBool>) -> anyhow::Result<()> {
    #[cfg(windows)]
    return windows::run(tx, stop);
    #[cfg(target_os = "linux")]
    return linux::run(tx, stop);
    #[cfg(target_os = "macos")]
    return macos::run(tx, stop);
    #[allow(unreachable_code)]
    {
        let _ = (tx, stop);
        anyhow::bail!("지원하지 않는 OS 입니다")
    }
}

/// 이벤트를 데몬에 넘긴다. 수신 측이 사라졌으면 오류.
pub(crate) fn emit(tx: &Tx, ev: LoginEvent) -> anyhow::Result<()> {
    tx.send(ev)
        .map_err(|_| anyhow::anyhow!("이벤트 수신 채널이 닫혔습니다"))
}
