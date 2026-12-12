//! 텔레그램 Bot API 클라이언트.

use crate::event::{LoginEvent, Outcome};
use serde_json::{json, Value};
use std::fmt::{self, Write as _};
use std::thread;
use std::time::Duration;

const API: &str = "https://api.telegram.org";

#[derive(Debug)]
pub enum TelegramError {
    Api { code: u16, description: String },
    Network(String),
}

impl fmt::Display for TelegramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api { code, description } => write!(f, "텔레그램 API 오류 {code}: {description}"),
            Self::Network(e) => write!(f, "네트워크 오류: {e}"),
        }
    }
}

impl std::error::Error for TelegramError {}

impl TelegramError {
    fn retryable(&self) -> bool {
        match self {
            Self::Network(_) => true,
            Self::Api { code, .. } => *code == 429 || *code >= 500,
        }
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build()
}

fn request(req: ureq::Request, body: Option<Value>, token: &str) -> Result<Value, TelegramError> {
    let res = match body {
        Some(b) => req.send_json(b),
        None => req.call(),
    };
    match res {
        Ok(r) => r
            .into_json()
            .map_err(|e| TelegramError::Network(e.to_string())),
        Err(ureq::Error::Status(code, r)) => {
            let v: Value = r.into_json().unwrap_or(Value::Null);
            Err(TelegramError::Api {
                code,
                description: v["description"]
                    .as_str()
                    .unwrap_or("알 수 없는 오류")
                    .to_string(),
            })
        }
        // 전송 오류 메시지에는 URL(=토큰)이 포함될 수 있으므로 가린다.
        Err(e) => Err(TelegramError::Network(e.to_string().replace(token, "***"))),
    }
}

pub fn send(token: &str, chat_id: &str, text: &str) -> Result<(), TelegramError> {
    let token = token.trim();
    let url = format!("{API}/bot{token}/sendMessage");
    let body = json!({
        "chat_id": chat_id.trim(),
        "text": text,
        "disable_web_page_preview": true,
    });
    request(agent().post(&url), Some(body), token).map(|_| ())
}

/// 일시 오류(네트워크, 429, 5xx)는 최대 3번까지 재시도한다.
pub fn send_with_retry(token: &str, chat_id: &str, text: &str) -> Result<(), TelegramError> {
    let delays = [2, 5, 15];
    let mut attempt = 0;
    loop {
        match send(token, chat_id, text) {
            Ok(()) => return Ok(()),
            Err(e) if e.retryable() && attempt < delays.len() => {
                log_warn!("텔레그램 전송 재시도 ({}): {e}", attempt + 1);
                thread::sleep(Duration::from_secs(delays[attempt]));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// 봇이 최근에 받은 메시지에서 채팅 ID 를 찾는다. (ID, 채팅 이름)
pub fn find_chat_id(token: &str) -> Result<Option<(String, String)>, TelegramError> {
    let token = token.trim();
    let url = format!("{API}/bot{token}/getUpdates");
    let v = request(agent().get(&url), None, token)?;
    let mut found = None;
    for update in v["result"].as_array().into_iter().flatten() {
        for key in [
            "message",
            "edited_message",
            "channel_post",
            "my_chat_member",
        ] {
            let chat = &update[key]["chat"];
            if let Some(id) = chat["id"].as_i64() {
                let name = chat["title"]
                    .as_str()
                    .or(chat["username"].as_str())
                    .or(chat["first_name"].as_str())
                    .unwrap_or("")
                    .to_string();
                found = Some((id.to_string(), name));
            }
        }
    }
    Ok(found)
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn format_event(ev: &LoginEvent, host: &str) -> String {
    let (icon, title) = match ev.outcome {
        Outcome::Success => ("✅", "로그인 성공"),
        Outcome::Failure => ("🚨", "로그인 실패"),
    };
    let mut s = format!(
        "{icon} {title}\n호스트: {host}\n사용자: {}\n방식: {}",
        ev.user, ev.method
    );
    if let Some(src) = &ev.source {
        let _ = write!(s, "\n출처: {src}");
    }
    if let Some(name) = &ev.source_host {
        let _ = write!(s, "\n접속 호스트: {name}");
    }
    if let Some(process) = &ev.process {
        let _ = write!(s, "\n프로세스: {process}");
    }
    if let Some(detail) = &ev.detail {
        let _ = write!(s, "\n사유: {detail}");
    }
    let _ = write!(s, "\n시각: {}", now());
    s
}

pub fn test_message(host: &str) -> String {
    format!(
        "🔔 logon-alert 테스트 메시지\n호스트: {host}\n시각: {}",
        now()
    )
}

pub fn start_message(host: &str) -> String {
    format!("🟢 logon-alert 감시 시작\n호스트: {host}\n시각: {}", now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_source_is_in_message() {
        let ev = LoginEvent::new(Outcome::Success, "ubuntu", "SSH (publickey)")
            .with_source(Some("198.51.100.23"));
        let text = format_event(&ev, "server1");
        assert!(text.contains("\n출처: 198.51.100.23\n"), "{text}");

        let local = LoginEvent::new(Outcome::Success, "bob", "콘솔 로그온");
        let text = format_event(&local, "pc");
        assert!(
            !text.contains("출처") && !text.contains("프로세스"),
            "{text}"
        );
    }

    #[test]
    fn host_and_process_are_in_message() {
        let mut ev = LoginEvent::new(Outcome::Failure, r"PC\bob", "콘솔 로그온")
            .with_source(Some("203.0.113.9"))
            .with_process(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                Some(26820),
            );
        ev.source_host = Some("client.example.net".into());
        let text = format_event(&ev, "pc");
        assert!(
            text.contains("\n접속 호스트: client.example.net\n"),
            "{text}"
        );
        assert!(
            text.contains(
                r"프로세스: C:\Program Files\Google\Chrome\Application\chrome.exe (PID 26820)"
            ),
            "{text}"
        );
    }
}
