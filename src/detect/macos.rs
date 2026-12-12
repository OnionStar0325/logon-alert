//! macOS: `log stream` 으로 통합 로그를 구독한다. root 권한이 필요하다.

use super::{emit, unixlog, Tx};
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PREDICATE: &str = r#"(process == "sshd" OR process == "sshd-session" OR process == "loginwindow" OR process == "authd" OR process == "opendirectoryd") AND (eventMessage CONTAINS "Accepted" OR eventMessage CONTAINS "Failed" OR eventMessage CONTAINS[c] "authenticat" OR eventMessage CONTAINS "screenIsUnlocked")"#;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn run(tx: Tx, stop: Arc<AtomicBool>) -> Result<()> {
    let mut child = Command::new("/usr/bin/log")
        .args([
            "stream",
            "--style",
            "ndjson",
            "--level",
            "info",
            "--predicate",
            PREDICATE,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("log stream 실행 실패")?;
    let stdout = child.stdout.take().context("log stream stdout 없음")?;
    let _guard = KillOnDrop(child);
    log_info!("macOS 통합 로그 감시 시작");

    for line in BufReader::new(stdout).lines() {
        let line = line?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // 첫 줄 "Filtering the log data using ..." 등 JSON 이 아닌 줄은 건너뛴다.
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(msg) = v["eventMessage"].as_str() else {
            continue;
        };
        let process = v["processImagePath"]
            .as_str()
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or("");
        let pid = v["processID"].as_u64();
        if let Some(mut ev) = unixlog::parse_macos(process, pid, msg) {
            if ev.user.is_empty() {
                ev.user = console_user();
            }
            emit(&tx, ev)?;
        }
    }
    bail!("log stream 이 종료되었습니다")
}

fn console_user() -> String {
    Command::new("/usr/bin/stat")
        .args(["-f%Su", "/dev/console"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(알 수 없음)".to_string())
}
