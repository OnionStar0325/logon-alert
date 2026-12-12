//! UI 에서 관리자 권한이 필요한 작업을 실행한다.
//! 이미 관리자면 같은 프로세스에서, 아니면 OS 권한 상승 창을 띄워 CLI 하위 명령으로 실행한다.

use anyhow::{bail, Result};
use std::process::Output;

pub fn run_privileged(args: &[&str]) -> Result<()> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    if crate::service::is_admin() {
        crate::cli(&owned)
    } else {
        run_elevated(&owned)
    }
}

fn check(out: Output, cancelled_codes: &[i32]) -> Result<()> {
    if out.status.success() {
        return Ok(());
    }
    let code = out.status.code().unwrap_or(-1);
    if cancelled_codes.contains(&code) {
        bail!("관리자 권한 요청이 취소되었습니다");
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    bail!(
        "관리자 작업 실패 (종료 코드 {code}). 로그: {}\n{}",
        crate::config::log_path().display(),
        stderr.trim()
    )
}

#[cfg(windows)]
fn run_elevated(args: &[String]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let ps = |s: &str| format!("'{}'", s.replace('\'', "''"));
    // Start-Process 는 인자를 공백으로 이어 붙이므로 각 인자를 큰따옴표로 감싼다.
    let arg_list = args
        .iter()
        .map(|a| ps(&format!("\"{a}\"")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "try {{ $p = Start-Process -FilePath {} -ArgumentList {arg_list} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop; exit $p.ExitCode }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1223 }}",
        ps(&exe.to_string_lossy())
    );
    let out = crate::util::command("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encode_utf16_base64(&script),
        ])
        .output()?;
    // 1223 = ERROR_CANCELLED (UAC 거부)
    check(out, &[1223])
}

#[cfg(windows)]
fn encode_utf16_base64(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// 관리자 프로세스가 실행할 임시 사본. 버려질 때 디렉터리째 지운다.
///
/// macOS 는 root 라도 다운로드·문서·데스크톱 폴더를 TCC 로 막는다. 그곳에서 실행한
/// 파일로 `service install` 을 하면 관리자 프로세스가 자기 실행 파일을 읽지 못해
/// `Operation not permitted` 로 실패하므로, 일반 사용자 권한으로 먼저 임시 폴더에 복사한다.
#[cfg(target_os = "macos")]
struct StagedExe {
    dir: std::path::PathBuf,
    exe: std::path::PathBuf,
}

#[cfg(target_os = "macos")]
impl StagedExe {
    fn new() -> Result<Self> {
        use anyhow::Context;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let current = std::env::current_exe()?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "logon-alert-elevate-{}-{nanos}",
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("임시 폴더 생성 실패: {}", dir.display()))?;
        // 여기서부터 실패하면 Drop 이 폴더를 지운다.
        let staged = Self {
            exe: dir.join("logon-alert"),
            dir,
        };
        std::fs::copy(&current, &staged.exe).with_context(|| {
            format!(
                "실행 파일을 임시 폴더로 복사하지 못했습니다: {}",
                current.display()
            )
        })?;
        std::fs::set_permissions(&staged.exe, std::fs::Permissions::from_mode(0o755))?;
        Ok(staged)
    }
}

#[cfg(target_os = "macos")]
impl Drop for StagedExe {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "macos")]
fn run_elevated(args: &[String]) -> Result<()> {
    // 실행 파일을 읽는 명령은 `service install` 뿐이라 그때만 임시 사본으로 실행한다.
    let staged = if args.first().map(String::as_str) == Some("service")
        && args.get(1).map(String::as_str) == Some("install")
    {
        Some(StagedExe::new()?)
    } else {
        None
    };
    let exe = match &staged {
        Some(s) => s.exe.clone(),
        None => std::env::current_exe()?,
    };
    let sh = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let cmd = std::iter::once(exe.to_string_lossy().into_owned())
        .chain(args.iter().cloned())
        .map(|s| sh(&s))
        .collect::<Vec<_>>()
        .join(" ");
    let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()?;
    // 사용자가 취소하면 osascript 가 1 로 끝나며 stderr 에 "-128" 이 찍힌다.
    if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("-128") {
        bail!("관리자 권한 요청이 취소되었습니다");
    }
    check(out, &[])
}

#[cfg(all(unix, not(target_os = "macos")))]
fn run_elevated(args: &[String]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let out = match std::process::Command::new("pkexec")
        .arg(&exe)
        .args(args)
        .output()
    {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "pkexec 이 없습니다. 터미널에서 `sudo {} {}` 를 실행하세요",
            exe.display(),
            args.join(" ")
        ),
        Err(e) => return Err(e.into()),
    };
    // 126 = 인증 취소/실패, 127 = 권한 부족
    check(out, &[126, 127])
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    #[test]
    fn staged_exe_is_copied_and_removed() {
        let staged = super::StagedExe::new().unwrap();
        let dir = staged.dir.clone();
        let current = std::env::current_exe().unwrap();
        assert_eq!(
            std::fs::read(&staged.exe).unwrap(),
            std::fs::read(current).unwrap()
        );
        drop(staged);
        assert!(!dir.exists());
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn base64_utf16() {
        // PowerShell: [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("ab"))
        assert_eq!(super::encode_utf16_base64("ab"), "YQBiAA==");
        assert_eq!(super::encode_utf16_base64("a"), "YQA=");
        assert_eq!(super::encode_utf16_base64("abc"), "YQBiAGMA");
    }
}
