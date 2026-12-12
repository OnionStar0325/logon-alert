//! Linux / macOS 의 sshd, PAM 로그 메시지 파서.

use crate::event::{LoginEvent, Outcome};
use regex::Regex;
use std::sync::LazyLock;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid regex")
}

static SSH_OK: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Accepted (\S+) for (\S+) from (\S+) port \d+"));
static SSH_FAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Failed (\S+) for (invalid user )?(\S+) from (\S+) port \d+"));
/// 공개키 전용 서버에서는 "Failed ..." 없이 이 줄만 남는다.
static SSH_INVALID: LazyLock<Regex> = LazyLock::new(|| re(r"^Invalid user (\S*) from (\S+)"));
static SSH_PAM_FAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^error: PAM: [Aa]uthentication (?:error|failure) for (?:illegal user )?(\S+) from (\S+)")
});
static PAM_AUTH_FAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"pam_unix\(([^:)]+):auth\): authentication failure"));
static PAM_SESSION: LazyLock<Regex> =
    LazyLock::new(|| re(r"pam_unix\(([^:)]+):session\): session opened for user ([^\s(]+)"));
static KV_USER: LazyLock<Regex> = LazyLock::new(|| re(r"\buser=(\S+)"));
static KV_RHOST: LazyLock<Regex> = LazyLock::new(|| re(r"\brhost=(\S+)"));
static MAC_AUTH_FAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"Failed to authenticate user <?([^\s>(]+)>?"));
/// 전통 syslog ("Dec 11 10:00:00 host sshd[1]: msg") 와 RFC3339 타임스탬프 형식.
static SYSLOG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+([^\s\[:]+)(?:\[(\d+)\])?:\s?(.*)$",
    )
});

/// 로그인이 아닌 PAM 세션 (cron, sudo 등) 은 무시한다.
const IGNORED_SESSIONS: &[&str] = &[
    "systemd-user",
    "cron",
    "crond",
    "CRON",
    "sudo",
    "sudo-i",
    "su",
    "su-l",
    "runuser",
    "runuser-l",
    "atd",
    "polkit-1",
];

fn is_ssh(name: &str) -> bool {
    name.starts_with("sshd")
}

fn service_label(service: &str) -> String {
    let graphical = [
        "gdm", "lightdm", "sddm", "xdm", "lxdm", "mdm", "kde", "cinnamon",
    ];
    match service {
        "login" => "콘솔 로그인 (tty)".to_string(),
        "xrdp-sesman" => "원격 데스크톱 (xrdp)".to_string(),
        "sudo" | "sudo-i" | "su" | "su-l" => format!("권한 상승 ({service})"),
        s if graphical.iter().any(|g| s.starts_with(g)) => format!("그래픽 로그인 ({s})"),
        s => s.to_string(),
    }
}

/// 전통 syslog 한 줄 (auth.log / secure) 을 해석한다.
pub fn parse_syslog_line(line: &str) -> Option<LoginEvent> {
    let caps = SYSLOG_LINE.captures(line)?;
    let pid = caps.get(2).and_then(|m| m.as_str().parse().ok());
    parse_message(&caps[1], pid, &caps[3])
}

/// `ident` 는 프로그램 이름 (sshd, login, gdm-password 등), `pid` 는 그 프로세스 ID, `msg` 는 로그 본문.
pub fn parse_message(ident: &str, pid: Option<u64>, msg: &str) -> Option<LoginEvent> {
    parse_body(ident, msg.trim()).map(|ev| ev.with_process(ident, pid))
}

fn parse_body(ident: &str, msg: &str) -> Option<LoginEvent> {
    if is_ssh(ident) {
        if let Some(c) = SSH_OK.captures(msg) {
            return Some(
                LoginEvent::new(Outcome::Success, &c[2], format!("SSH ({})", &c[1]))
                    .with_source(Some(&c[3])),
            );
        }
        if let Some(c) = SSH_FAIL.captures(msg) {
            let detail = if c.get(2).is_some() {
                "존재하지 않는 사용자".to_string()
            } else {
                format!("인증 실패 ({})", &c[1])
            };
            return Some(
                LoginEvent::new(Outcome::Failure, &c[3], "SSH")
                    .with_source(Some(&c[4]))
                    .with_detail(detail),
            );
        }
        if let Some(c) = SSH_INVALID.captures(msg) {
            let user = if c[1].is_empty() {
                "(빈 이름)"
            } else {
                &c[1]
            };
            return Some(
                LoginEvent::new(Outcome::Failure, user, "SSH")
                    .with_source(Some(&c[2]))
                    .with_detail("존재하지 않는 사용자"),
            );
        }
        if let Some(c) = SSH_PAM_FAIL.captures(msg) {
            return Some(
                LoginEvent::new(Outcome::Failure, &c[1], "SSH")
                    .with_source(Some(&c[2]))
                    .with_detail("인증 실패 (PAM)"),
            );
        }
    }

    if let Some(c) = PAM_AUTH_FAIL.captures(msg) {
        let service = &c[1];
        // SSH 는 위의 "Failed ..." 줄로 이미 처리하므로 중복을 피한다.
        if is_ssh(service) {
            return None;
        }
        let user = KV_USER
            .captures(msg)
            .map(|u| u[1].to_string())
            .unwrap_or_else(|| "(알 수 없음)".to_string());
        let rhost = KV_RHOST.captures(msg).map(|h| h[1].to_string());
        return Some(
            LoginEvent::new(Outcome::Failure, &user, service_label(service))
                .with_source(rhost.as_deref())
                .with_detail("비밀번호 불일치"),
        );
    }

    if let Some(c) = PAM_SESSION.captures(msg) {
        let service = &c[1];
        if is_ssh(service) || IGNORED_SESSIONS.contains(&service) {
            return None;
        }
        return Some(LoginEvent::new(
            Outcome::Success,
            &c[2],
            service_label(service),
        ));
    }

    None
}

/// macOS 통합 로그 메시지. 사용자를 알 수 없으면 user 는 빈 문자열이다 (호출 측이 콘솔 사용자로 채움).
pub fn parse_macos(process: &str, pid: Option<u64>, msg: &str) -> Option<LoginEvent> {
    if let Some(ev) = parse_message(process, pid, msg) {
        return Some(ev);
    }
    let ev = match process {
        "loginwindow" if msg.contains("screenIsUnlocked") => {
            Some(LoginEvent::new(Outcome::Success, "", "화면 잠금 해제"))
        }
        "authd" | "opendirectoryd" | "loginwindow" => {
            let c = MAC_AUTH_FAIL.captures(msg)?;
            let user = match &c[1] {
                "private" => "(비공개)",
                u => u,
            };
            Some(
                LoginEvent::new(Outcome::Failure, user, format!("로컬 인증 ({process})"))
                    .with_detail("비밀번호 불일치"),
            )
        }
        _ => None,
    };
    ev.map(|ev| ev.with_process(process, pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_accepted() {
        let ev = parse_syslog_line(
            "Dec 11 10:00:00 web sshd[1234]: Accepted publickey for alice from 10.0.0.5 port 51234 ssh2: ED25519 SHA256:x",
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Success);
        assert_eq!(ev.user, "alice");
        assert_eq!(ev.method, "SSH (publickey)");
        assert_eq!(ev.source.as_deref(), Some("10.0.0.5"));
        assert_eq!(ev.process.as_deref(), Some("sshd (PID 1234)"));
    }

    #[test]
    fn ssh_failed_invalid_user_rfc3339() {
        let ev = parse_syslog_line(
            "2026-12-11T10:00:00.123456+09:00 web sshd-session[99]: Failed password for invalid user admin from 203.0.113.9 port 4022 ssh2",
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(ev.user, "admin");
        assert_eq!(ev.detail.as_deref(), Some("존재하지 않는 사용자"));
        assert_eq!(ev.source.as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn ssh_invalid_user_publickey_only() {
        let ev = parse_message(
            "sshd",
            None,
            "Invalid user nosuchuser-test from 198.51.100.23 port 52825",
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(ev.user, "nosuchuser-test");
        assert_eq!(ev.source.as_deref(), Some("198.51.100.23"));
        let ev = parse_message("sshd", None, "Invalid user  from 1.2.3.4 port 1").unwrap();
        assert_eq!(ev.user, "(빈 이름)");
        // 뒤따르는 "Connection closed" 줄은 이벤트가 아니다.
        assert!(parse_message(
            "sshd",
            None,
            "Connection closed by invalid user x 1.2.3.4 port 1 [preauth]"
        )
        .is_none());
    }

    #[test]
    fn pam_failure_for_sshd_is_deduplicated() {
        let msg = "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root";
        assert!(parse_message("sshd", None, msg).is_none());
    }

    #[test]
    fn pam_failure_gdm_with_empty_rhost() {
        let msg = "pam_unix(gdm-password:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=bob";
        let ev = parse_message("gdm-password]", None, msg).unwrap();
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(ev.user, "bob");
        assert_eq!(ev.source, None);
        assert_eq!(ev.method, "그래픽 로그인 (gdm-password)");
    }

    #[test]
    fn console_session_opened() {
        let ev = parse_syslog_line(
            "Dec 11 10:00:00 web login[812]: pam_unix(login:session): session opened for user carol(uid=1000) by LOGIN(uid=0)",
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Success);
        assert_eq!(ev.user, "carol");
        assert_eq!(ev.method, "콘솔 로그인 (tty)");
    }

    #[test]
    fn ignored_sessions() {
        for line in [
            "Dec 11 10:00:00 web CRON[1]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
            "Dec 11 10:00:00 web sudo: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
            "Dec 11 10:00:00 web sshd[1]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)",
        ] {
            assert!(parse_syslog_line(line).is_none(), "{line}");
        }
    }

    #[test]
    fn non_ssh_ident_does_not_match_ssh_patterns() {
        assert!(parse_message(
            "bash",
            None,
            "Accepted password for x from 1.1.1.1 port 1 ssh2"
        )
        .is_none());
    }

    #[test]
    fn macos_patterns() {
        let ev = parse_macos(
            "sshd",
            Some(77),
            "error: PAM: authentication error for illegal user test from 192.168.0.7",
        )
        .unwrap();
        assert_eq!((ev.outcome, ev.user.as_str()), (Outcome::Failure, "test"));

        let ev = parse_macos(
            "authd",
            Some(77),
            "Failed to authenticate user <dave> (error: 9).",
        )
        .unwrap();
        assert_eq!(ev.user, "dave");
        assert_eq!(ev.process.as_deref(), Some("authd (PID 77)"));

        let ev = parse_macos(
            "loginwindow",
            Some(77),
            "sending distributed notification: com.apple.screenIsUnlocked",
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Success);
        assert_eq!(ev.user, "");
    }
}
