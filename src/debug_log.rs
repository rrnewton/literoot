//! Env-gated debug lines for wedge/latency diagnosis.
//!
//! `LITEROOT_DEBUG_FILE=<path>`: syscall/park/resume lines go to
//! that file as `t=<monotonic ms> tid=<tid> <what>`, where
//! `<what>` carries names and numbers only (syscall name, stop
//! signal/event, resume mode/signal): never arguments, paths,
//! argv or envp. Unset: no file is opened and nothing changes;
//! the existing `LITEROOT_DEBUG` stderr lines stay as they were.

use std::io::Write;
use std::sync::OnceLock;
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();
static FILE: OnceLock<Option<std::sync::Mutex<std::fs::File>>> = OnceLock::new();

fn elapsed_ms() -> u128 {
    START.get_or_init(Instant::now).elapsed().as_millis()
}

fn file() -> Option<&'static std::sync::Mutex<std::fs::File>> {
    FILE.get_or_init(|| {
        let path = std::env::var_os("LITEROOT_DEBUG_FILE")?;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
            .map(std::sync::Mutex::new)
    })
    .as_ref()
}

pub fn format_line(ms: u128, tid: i32, what: &str) -> String {
    format!("t={ms} tid={tid} {what}")
}

/// Write one debug line to the debug file when configured.
/// No-op (and no file opened) when `LITEROOT_DEBUG_FILE` is unset.
pub fn line(tid: i32, what: &str) {
    if let Some(f) = file() {
        let l = format_line(elapsed_ms(), tid, what);
        if let Ok(mut g) = f.lock() {
            let _ = writeln!(g, "{l}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_line_carries_time_tid_and_name_only() {
        assert_eq!(
            format_line(42, 7, "syscall execve"),
            "t=42 tid=7 syscall execve"
        );
        assert_eq!(
            format_line(0, 1, "park sig=19 event=0"),
            "t=0 tid=1 park sig=19 event=0"
        );
    }

    #[test]
    fn debug_file_write_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "literoot-debug-log-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(f, "{}", format_line(3, 9, "resume mode=Syscall sig=0")).unwrap();
        }
        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body, "t=3 tid=9 resume mode=Syscall sig=0\n");
        let _ = std::fs::remove_file(&path);
    }
}
