//! 감지 데몬: OS 감지기에서 이벤트를 받아 필터링 후 텔레그램으로 보낸다.
//! 설정 파일이 바뀌면 재시작 없이 다시 읽는다.

use crate::config::{self, Config};
use crate::detect;
use crate::event::{LoginEvent, Outcome};
use crate::telegram;
use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// 같은 성공 이벤트가 연달아 기록되는 경우(예: Windows 관리자 계정의 분할 토큰)를 묶는 시간.
const SUCCESS_DEDUP: Duration = Duration::from_secs(10);
/// 역방향 DNS 조회 최대 대기 시간.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);

pub fn run(stop: Arc<AtomicBool>) -> Result<()> {
    let path = config::config_path();
    let mut cfg = load_or_default(&path);
    let mut mtime = modified(&path);
    log_info!("데몬 시작 (설정: {})", path.display());

    if !cfg.is_ready() {
        log_warn!("텔레그램 봇 토큰/채팅 ID 가 비어 있습니다. 설정 UI 에서 입력하세요.");
    } else if cfg.notify_daemon_start {
        send(&cfg, &telegram::start_message(&cfg.host()));
    }

    let (tx, rx) = mpsc::channel::<LoginEvent>();
    let det_stop = stop.clone();
    thread::spawn(move || loop {
        if det_stop.load(Ordering::Relaxed) {
            break;
        }
        match detect::run(tx.clone(), det_stop.clone()) {
            Ok(()) => {}
            Err(e) => log_error!("감지기 오류: {e:#}"),
        }
        if det_stop.load(Ordering::Relaxed) {
            break;
        }
        log_info!("5초 후 감지기 재시작");
        sleep_unless(&det_stop, Duration::from_secs(5));
    });

    let mut gate = Gate::default();
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => handle(&cfg, &mut gate, ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let m = modified(&path);
        if m != mtime {
            mtime = m;
            match config::load_from(&path) {
                Ok(c) => {
                    cfg = c;
                    log_info!("설정을 다시 불러왔습니다");
                }
                Err(e) => log_warn!("설정 다시 읽기 실패: {e:#}"),
            }
        }
    }
    log_info!("데몬 종료");
    Ok(())
}

fn handle(cfg: &Config, gate: &mut Gate, ev: LoginEvent) {
    log_info!(
        "감지: {:?} user={} method={} source={} process={}",
        ev.outcome,
        ev.user,
        ev.method,
        ev.source.as_deref().unwrap_or("-"),
        ev.process.as_deref().unwrap_or("-")
    );
    if !cfg.wants(&ev) {
        return;
    }
    if !cfg.is_ready() {
        log_warn!("텔레그램 설정이 없어 알림을 보내지 않았습니다");
        return;
    }
    let Some(suppressed) = gate.admit(&ev, cfg) else {
        return;
    };
    let mut ev = ev;
    ev.source_host = ev.source_ip().and_then(reverse_dns).filter(|name| {
        // Windows 는 출처에 워크스테이션 이름이 이미 들어 있다: "IP (NAME)".
        let short = name.split('.').next().unwrap_or(name);
        !ev.source.as_deref().is_some_and(|s| {
            s.to_lowercase()
                .contains(&format!("({})", short.to_lowercase()))
        })
    });
    let mut text = telegram::format_event(&ev, &cfg.host());
    if ev.outcome == Outcome::Failure && suppressed > 0 {
        text.push_str(&format!(
            "\n(직전 알림 이후 같은 출처/사용자의 실패 {suppressed}건은 알림 생략)"
        ));
    }
    send(cfg, &text);
}

/// 원격 IP 의 역방향 DNS 이름. 응답이 늦으면 알림을 막지 않도록 포기한다.
fn reverse_dns(ip: IpAddr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(dns_lookup::lookup_addr(&ip).ok());
    });
    rx.recv_timeout(DNS_TIMEOUT)
        .ok()
        .flatten()
        .map(|name| name.trim_end_matches('.').to_string())
        .filter(|name| !name.is_empty() && name.parse::<IpAddr>().is_err())
}

fn send(cfg: &Config, text: &str) {
    match telegram::send_with_retry(&cfg.bot_token, &cfg.chat_id, text) {
        Ok(()) => log_info!("알림 전송 완료"),
        Err(e) => log_error!("알림 전송 실패: {e}"),
    }
}

/// 중복/폭주 알림 억제.
#[derive(Default)]
struct Gate {
    recent: HashMap<String, (Instant, u32)>,
}

impl Gate {
    /// 보내야 하면 Some(그동안 생략된 건수), 억제하면 None.
    fn admit(&mut self, ev: &LoginEvent, cfg: &Config) -> Option<u32> {
        let window = match ev.outcome {
            Outcome::Success => SUCCESS_DEDUP,
            Outcome::Failure => Duration::from_secs(cfg.failure_cooldown_secs),
        };
        let now = Instant::now();
        if self.recent.len() > 1000 {
            self.recent
                .retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(3600));
        }
        let key = ev.key();
        if let Some((last, count)) = self.recent.get_mut(&key) {
            if now.duration_since(*last) < window {
                *count += 1;
                return None;
            }
        }
        let skipped = self
            .recent
            .insert(key, (now, 0))
            .map(|(_, n)| n)
            .unwrap_or(0);
        Some(skipped)
    }
}

fn load_or_default(path: &Path) -> Config {
    config::load_from(path).unwrap_or_else(|e| {
        log_error!("설정 읽기 실패, 기본값 사용: {e:#}");
        Config::default()
    })
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

pub fn sleep_unless(stop: &AtomicBool, total: Duration) {
    let step = Duration::from_millis(200);
    let mut waited = Duration::ZERO;
    while waited < total && !stop.load(Ordering::Relaxed) {
        thread::sleep(step);
        waited += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_dns_skips_loopback() {
        assert_eq!(reverse_dns("127.0.0.1".parse().unwrap()), None);
        assert_eq!(reverse_dns("::1".parse().unwrap()), None);
    }

    /// 실제 DNS 조회 (네트워크 필요): cargo test -- --ignored
    #[test]
    #[ignore]
    fn reverse_dns_public() {
        assert_eq!(
            reverse_dns("8.8.8.8".parse().unwrap()).as_deref(),
            Some("dns.google")
        );
    }

    #[test]
    fn failure_cooldown_counts_suppressed() {
        let cfg = Config {
            failure_cooldown_secs: 60,
            ..Config::default()
        };
        let ev = LoginEvent::new(Outcome::Failure, "root", "SSH").with_source(Some("1.2.3.4"));
        let mut gate = Gate::default();
        assert_eq!(gate.admit(&ev, &cfg), Some(0));
        assert_eq!(gate.admit(&ev, &cfg), None);
        assert_eq!(gate.admit(&ev, &cfg), None);
        // 같은 출처의 다른 사용자 이름도 묶인다 (무차별 대입)
        let renamed =
            LoginEvent::new(Outcome::Failure, "admin", "SSH").with_source(Some("1.2.3.4"));
        assert_eq!(gate.admit(&renamed, &cfg), None);
        // 다른 출처는 별도 키
        let other = ev.clone().with_source(Some("5.6.7.8"));
        assert_eq!(gate.admit(&other, &cfg), Some(0));
    }

    #[test]
    fn zero_cooldown_never_suppresses_failures() {
        let cfg = Config {
            failure_cooldown_secs: 0,
            ..Config::default()
        };
        let ev = LoginEvent::new(Outcome::Failure, "root", "SSH");
        let mut gate = Gate::default();
        assert_eq!(gate.admit(&ev, &cfg), Some(0));
        assert_eq!(gate.admit(&ev, &cfg), Some(0));
    }
}
