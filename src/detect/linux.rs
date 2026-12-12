//! Linux: systemd journal 을 우선 쓰고, 없으면 auth.log / secure 파일을 따라 읽는다.

use super::{emit, unixlog, Tx};
use anyhow::{anyhow, bail, Context, Result};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const LOG_FILES: &[&str] = &["/var/log/auth.log", "/var/log/secure"];

pub fn run(tx: Tx, stop: Arc<AtomicBool>) -> Result<()> {
    if Path::new("/run/systemd/journal").exists() && which("journalctl") {
        run_journal(&tx, &stop)
    } else {
        let path = LOG_FILES
            .iter()
            .find(|p| Path::new(p).exists())
            .ok_or_else(|| anyhow!("journald 도 없고 {LOG_FILES:?} 도 없습니다"))?;
        run_file(path, &tx, &stop)
    }
}

fn which(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_journal(tx: &Tx, stop: &AtomicBool) -> Result<()> {
    // SYSLOG_FACILITY 4 = auth (sshd), 10 = authpriv (PAM)
    let mut child = Command::new("journalctl")
        .args([
            "-f",
            "-n",
            "0",
            "-o",
            "json",
            "--no-pager",
            "SYSLOG_FACILITY=4",
            "SYSLOG_FACILITY=10",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("journalctl 실행 실패")?;
    let stdout = child.stdout.take().context("journalctl stdout 없음")?;
    let _guard = KillOnDrop(child);
    log_info!("journald 감시 시작");

    for line in BufReader::new(stdout).lines() {
        let line = line?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        // MESSAGE 가 UTF-8 이 아니면 바이트 배열로 오므로 건너뛴다.
        let Some(msg) = v["MESSAGE"].as_str() else {
            continue;
        };
        let ident = v["SYSLOG_IDENTIFIER"].as_str().unwrap_or("");
        let pid = v["_PID"]
            .as_str()
            .or_else(|| v["SYSLOG_PID"].as_str())
            .and_then(|p| p.parse().ok());
        if let Some(ev) = unixlog::parse_message(ident, pid, msg) {
            emit(tx, ev)?;
        }
    }
    bail!("journalctl 이 종료되었습니다")
}

/// `tail -F` 처럼 파일 끝부터 따라 읽고, 로테이션(inode 변경/크기 감소)을 처리한다.
fn run_file(path: &str, tx: &Tx, stop: &AtomicBool) -> Result<()> {
    let mut file = File::open(path).with_context(|| format!("{path} 열기 실패"))?;
    let mut pos = file.seek(SeekFrom::End(0))?;
    let mut inode = file.metadata()?.ino();
    let mut partial = String::new();
    log_info!("{path} 감시 시작");

    while !stop.load(Ordering::Relaxed) {
        if let Ok(meta) = fs::metadata(path) {
            if meta.ino() != inode || meta.len() < pos {
                file = File::open(path)?;
                inode = meta.ino();
                pos = 0;
                partial.clear();
            }
        }
        file.seek(SeekFrom::Start(pos))?;
        let mut chunk = Vec::new();
        file.read_to_end(&mut chunk)?;
        pos += chunk.len() as u64;
        partial.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(nl) = partial.find('\n') {
            let line: String = partial.drain(..=nl).collect();
            if let Some(ev) = unixlog::parse_syslog_line(line.trim_end()) {
                emit(tx, ev)?;
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}
