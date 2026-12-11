//! logon-alert: 로그인 성공/실패를 감지해 텔레그램으로 알림을 보낸다.
//!
//! - 인자 없이 실행하면 설정 UI가 열린다.
//! - `daemon` 하위 명령이 감지/발송 데몬이다 (Windows 서비스, systemd, launchd 로 등록).

// UI 없이 빌드하면 UI 전용 함수(권한 상승, 채팅 ID 찾기 등)가 쓰이지 않는다.
#![cfg_attr(not(feature = "ui"), allow(dead_code))]

#[macro_use]
mod logging;

mod config;
mod daemon;
mod detect;
mod elevate;
mod event;
mod service;
mod telegram;
#[cfg(feature = "ui")]
mod ui;
mod util;

#[cfg(not(feature = "ui"))]
mod ui {
    pub fn run() -> anyhow::Result<()> {
        anyhow::bail!(
            "UI 없이 빌드되었습니다 (`ui` 기능 꺼짐). `logon-alert config import <파일>` 로 설정하세요.\n\n{}",
            crate::USAGE
        )
    }
}

use anyhow::{bail, Result};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const USAGE: &str = "\
사용법: logon-alert [명령]

  (명령 없음) | ui           설정 UI 열기
  daemon                     감지 데몬을 포그라운드로 실행
  service install            데몬을 시스템 서비스로 설치하고 시작 (관리자 권한)
  service uninstall          서비스 중지 및 제거 (관리자 권한)
  service start|stop         서비스 시작/중지 (관리자 권한)
  service status             서비스 상태 출력
  config path                설정 파일 경로 출력
  config export <파일>       현재 설정을 파일로 내보내기 (관리자 권한)
  config import <파일>       파일의 설정을 시스템 설정으로 저장 (관리자 권한)
  test                       저장된 설정으로 테스트 메시지 전송
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // 더블클릭으로 실행했을 때 콘솔 창이 남지 않게 한다.
        #[cfg(windows)]
        unsafe {
            let _ = windows::Win32::System::Console::FreeConsole();
        }
        exit_with(ui::run());
    }
    exit_with(cli(&args));
}

fn exit_with(result: Result<()>) -> ! {
    match result {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            log_error!("{e:#}");
            std::process::exit(1);
        }
    }
}

/// CLI 명령 실행. UI가 이미 관리자 권한일 때 권한 작업을 같은 프로세스에서 실행할 때도 쓴다.
pub fn cli(args: &[String]) -> Result<()> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ui"] => ui::run(),
        ["daemon"] => {
            logging::init_file(&config::log_path());
            daemon::run(Arc::new(AtomicBool::new(false)))
        }
        ["daemon", "--service"] => {
            logging::init_file(&config::log_path());
            #[cfg(windows)]
            {
                service::windows_dispatch()
            }
            #[cfg(not(windows))]
            {
                daemon::run(Arc::new(AtomicBool::new(false)))
            }
        }
        ["service", "status"] => {
            println!("{}", service::status().label());
            Ok(())
        }
        ["service", op] => {
            logging::init_file(&config::log_path());
            service::execute(op)
        }
        ["config", "path"] => {
            println!("{}", config::config_path().display());
            Ok(())
        }
        ["config", "export", path] => {
            logging::init_file(&config::log_path());
            config::export_to(Path::new(path))
        }
        ["config", "import", path] => {
            logging::init_file(&config::log_path());
            config::import_from(Path::new(path))
        }
        ["test"] => {
            let cfg = config::load()?;
            if !cfg.is_ready() {
                bail!("봇 토큰과 채팅 ID가 설정되지 않았습니다");
            }
            telegram::send(
                &cfg.bot_token,
                &cfg.chat_id,
                &telegram::test_message(&cfg.host()),
            )?;
            println!("전송 완료");
            Ok(())
        }
        ["help"] | ["-h"] | ["--help"] => {
            print!("{USAGE}");
            Ok(())
        }
        _ => bail!("알 수 없는 명령입니다.\n\n{USAGE}"),
    }
}
