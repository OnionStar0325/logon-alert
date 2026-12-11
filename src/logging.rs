//! 최소 로거: stderr 와 (설정된 경우) 로그 파일에 기록한다.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

static SINK: OnceLock<Mutex<Option<File>>> = OnceLock::new();
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// 로그 파일을 연다. 실패하면 stderr 에만 기록한다.
pub fn init_file(path: &Path) {
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::rename(path, path.with_extension("log.old"));
        }
    }
    let file = OpenOptions::new().create(true).append(true).open(path).ok();
    let _ = SINK.set(Mutex::new(file));
}

pub fn write(level: &str, msg: std::fmt::Arguments) {
    let line = format!(
        "{} [{level}] {msg}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    );
    eprintln!("{line}");
    if let Some(sink) = SINK.get() {
        if let Ok(mut guard) = sink.lock() {
            if let Some(file) = guard.as_mut() {
                let _ = writeln!(file, "{line}");
            }
        }
    }
}

macro_rules! log_info {
    ($($t:tt)*) => { $crate::logging::write("INFO", format_args!($($t)*)) };
}
macro_rules! log_warn {
    ($($t:tt)*) => { $crate::logging::write("WARN", format_args!($($t)*)) };
}
macro_rules! log_error {
    ($($t:tt)*) => { $crate::logging::write("ERROR", format_args!($($t)*)) };
}
