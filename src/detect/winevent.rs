//! Windows 보안 이벤트 (4624/4625) XML 파서.

use crate::event::{LoginEvent, Outcome};

/// 알림 대상 성공 로그온 유형: 대화형, 잠금 해제, 원격 대화형(RDP), 캐시된 대화형.
/// 네트워크(3)/서비스(5)/배치(4) 로그온은 매우 잦아 제외한다.
const SUCCESS_LOGON_TYPES: &[u32] = &[2, 7, 10, 11];

pub fn record_id(xml: &str) -> Option<u64> {
    tag(xml, "EventRecordID")?.trim().parse().ok()
}

pub fn parse(xml: &str) -> Option<LoginEvent> {
    let id: u32 = tag(xml, "EventID")?.trim().parse().ok()?;
    let user = data(xml, "TargetUserName")?;
    let domain = data(xml, "TargetDomainName").unwrap_or_default();
    let logon_type: u32 = data(xml, "LogonType")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);

    if user == "-" || user.ends_with('$') || is_system_account(&user, &domain) {
        return None;
    }
    let who = if domain.is_empty() || domain == "-" {
        user.clone()
    } else {
        format!("{domain}\\{user}")
    };
    let source = remote_source(xml, logon_type);
    let process = data(xml, "ProcessName").unwrap_or_default();
    let pid = data(xml, "ProcessId").and_then(|p| parse_hex(&p));

    match id {
        4624 if SUCCESS_LOGON_TYPES.contains(&logon_type) => Some(
            LoginEvent::new(Outcome::Success, &who, logon_type_label(logon_type))
                .with_source(source.as_deref())
                .with_process(&process, pid),
        ),
        4625 => {
            let status = data(xml, "SubStatus")
                .filter(|s| !is_zero(s))
                .or_else(|| data(xml, "Status"));
            let mut ev = LoginEvent::new(Outcome::Failure, &who, logon_type_label(logon_type))
                .with_source(source.as_deref())
                .with_process(&process, pid);
            if let Some(code) = status {
                ev = ev.with_detail(failure_reason(&code));
            }
            Some(ev)
        }
        _ => None,
    }
}

fn is_system_account(user: &str, domain: &str) -> bool {
    let u = user.to_ascii_uppercase();
    let d = domain.to_ascii_uppercase();
    matches!(
        u.as_str(),
        "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON"
    ) || u.starts_with("DWM-")
        || u.starts_with("UMFD-")
        || d == "WINDOW MANAGER"
        || d == "FONT DRIVER HOST"
}

fn remote_source(xml: &str, logon_type: u32) -> Option<String> {
    let ip = data(xml, "IpAddress").filter(|ip| !matches!(ip.as_str(), "-" | "127.0.0.1" | "::1"));
    let ws = data(xml, "WorkstationName").filter(|w| w != "-");
    match (ip, ws) {
        (Some(ip), Some(ws)) => Some(format!("{ip} ({ws})")),
        (Some(ip), None) => Some(ip),
        (None, Some(ws)) if matches!(logon_type, 3 | 8 | 10) => Some(ws),
        _ => None,
    }
}

fn logon_type_label(t: u32) -> String {
    match t {
        2 => "콘솔 로그온".into(),
        3 => "네트워크 로그온 (SMB/NLA 등)".into(),
        4 => "배치".into(),
        5 => "서비스".into(),
        7 => "잠금 해제".into(),
        8 => "네트워크 (평문)".into(),
        9 => "새 자격 증명 (RunAs)".into(),
        10 => "원격 데스크톱 (RDP)".into(),
        11 => "캐시된 자격 증명".into(),
        other => format!("로그온 유형 {other}"),
    }
}

/// "0x68c4" 같은 16진수 문자열.
fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

fn is_zero(code: &str) -> bool {
    parse_hex(code) == Some(0)
}

fn failure_reason(code: &str) -> String {
    let reason = match code.trim().to_ascii_lowercase().as_str() {
        "0xc000006a" => "잘못된 비밀번호",
        "0xc0000064" => "존재하지 않는 사용자",
        "0xc000006d" => "사용자 이름 또는 비밀번호 오류",
        "0xc0000234" => "계정 잠김",
        "0xc0000072" => "계정 비활성화",
        "0xc000006f" => "허용되지 않은 로그온 시간",
        "0xc0000070" => "허용되지 않은 워크스테이션",
        "0xc0000071" => "비밀번호 만료",
        "0xc0000193" => "계정 만료",
        "0xc0000133" => "시간 동기화 오류",
        "0xc000015b" => "허용되지 않은 로그온 유형",
        "0xc0000224" => "비밀번호 변경 필요",
        "0xc0000413" => "인증 방화벽 차단",
        _ => return format!("상태 코드 {code}"),
    };
    format!("{reason} ({code})")
}

/// `<Name ...>값</Name>` 의 값.
fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let mut from = 0;
    loop {
        let start = xml[from..].find(&open)? + from;
        let after = start + open.len();
        match xml[after..].chars().next()? {
            '>' | ' ' | '/' => {
                let gt = xml[after..].find('>')? + after;
                if xml[..gt].ends_with('/') {
                    return Some(String::new());
                }
                let close = format!("</{name}>");
                let end = xml[gt + 1..].find(&close)? + gt + 1;
                return Some(unescape(&xml[gt + 1..end]));
            }
            _ => from = after,
        }
    }
}

/// `<Data Name='Name'>값</Data>` 의 값. 비어 있으면 None.
fn data(xml: &str, name: &str) -> Option<String> {
    for q in ['\'', '"'] {
        let pat = format!("<Data Name={q}{name}{q}");
        if let Some(start) = xml.find(&pat) {
            let rest = &xml[start + pat.len()..];
            let rest = rest.strip_prefix('>')?;
            let end = rest.find("</Data>")?;
            let value = unescape(&rest[..end]);
            return if value.is_empty() { None } else { Some(value) };
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: u32, record: u64, data: &[(&str, &str)]) -> String {
        let fields: String = data
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    format!("<Data Name='{k}'/>")
                } else {
                    format!("<Data Name='{k}'>{v}</Data>")
                }
            })
            .collect();
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID><EventRecordID>{record}</EventRecordID></System><EventData>{fields}</EventData></Event>"
        )
    }

    #[test]
    fn rdp_success() {
        let xml = event(
            4624,
            42,
            &[
                ("TargetUserName", "alice"),
                ("TargetDomainName", "DESKTOP-1"),
                ("LogonType", "10"),
                ("WorkstationName", "LAPTOP"),
                ("IpAddress", "192.168.0.20"),
            ],
        );
        assert_eq!(record_id(&xml), Some(42));
        let ev = parse(&xml).unwrap();
        assert_eq!(ev.outcome, Outcome::Success);
        assert_eq!(ev.user, "DESKTOP-1\\alice");
        assert_eq!(ev.method, "원격 데스크톱 (RDP)");
        assert_eq!(ev.source.as_deref(), Some("192.168.0.20 (LAPTOP)"));
    }

    #[test]
    fn network_success_and_system_accounts_ignored() {
        let net = event(4624, 1, &[("TargetUserName", "alice"), ("LogonType", "3")]);
        assert!(parse(&net).is_none());
        let dwm = event(
            4624,
            2,
            &[
                ("TargetUserName", "DWM-1"),
                ("TargetDomainName", "Window Manager"),
                ("LogonType", "2"),
            ],
        );
        assert!(parse(&dwm).is_none());
        let machine = event(4624, 3, &[("TargetUserName", "PC$"), ("LogonType", "2")]);
        assert!(parse(&machine).is_none());
    }

    #[test]
    fn failure_reason_uses_substatus() {
        let xml = event(
            4625,
            7,
            &[
                ("TargetUserName", "bob"),
                ("TargetDomainName", "PC"),
                ("Status", "0xc000006d"),
                ("SubStatus", "0xc000006a"),
                ("LogonType", "2"),
                ("IpAddress", "127.0.0.1"),
                ("WorkstationName", "PC"),
                ("ProcessId", "0x68c4"),
                (
                    "ProcessName",
                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                ),
            ],
        );
        let ev = parse(&xml).unwrap();
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(
            ev.process.as_deref(),
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe (PID 26820)")
        );
        assert_eq!(ev.detail.as_deref(), Some("잘못된 비밀번호 (0xc000006a)"));
        assert_eq!(ev.source, None);
    }

    #[test]
    fn failure_falls_back_to_status_and_escapes() {
        let xml = event(
            4625,
            8,
            &[
                ("TargetUserName", "a&amp;b"),
                ("Status", "0xc0000234"),
                ("SubStatus", "0x0"),
                ("LogonType", "3"),
                ("WorkstationName", "ATTACKER"),
                ("IpAddress", "-"),
                ("ProcessId", "0x0"),
                ("ProcessName", "-"),
            ],
        );
        let ev = parse(&xml).unwrap();
        assert_eq!(ev.user, "a&b");
        assert_eq!(ev.process, None);
        assert_eq!(ev.detail.as_deref(), Some("계정 잠김 (0xc0000234)"));
        assert_eq!(ev.source.as_deref(), Some("ATTACKER"));
    }
}
