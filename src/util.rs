use std::ffi::OsStr;
use std::process::Command;

/// 콘솔 창을 띄우지 않는 Command (Windows). 다른 OS 에서는 일반 Command.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// 명령을 실행하고 실패하면 stderr 를 담은 오류를 돌려준다.
pub fn run(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = command(program).args(args).output()?;
    if !out.status.success() {
        anyhow::bail!(
            "`{program} {}` 실패 ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
