//! `--version`, `--help` and unknown arguments end the relay at once: it starts no service,
//! binds no port and creates no file, even with a valid configuration in place.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail loudly")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test. A compiler cache may hide cargo's variable; the binary then sits in
/// the folder above the test's own.
fn binary() -> PathBuf {
    option_env!("CARGO_BIN_EXE_soulshale-relay").map_or_else(
        || {
            let exe = std::env::current_exe().unwrap();
            exe.parent()
                .and_then(Path::parent)
                .unwrap()
                .join("soulshale-relay")
        },
        PathBuf::from,
    )
}

/// Runs the relay in `dir`, which holds only `relay.toml`. It must end within ten seconds (a
/// relay it started would not) and leave nothing else in the folder.
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(binary())
        .args(args)
        .current_dir(dir)
        .env_remove("SOULSHALE_RELAY_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            panic!("{args:?} started instead of exiting");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut out).unwrap();
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| n != "relay.toml")
        .collect();
    assert!(left.is_empty(), "{args:?} created {left:?}");
    (status.code(), out)
}

#[test]
fn version_help_and_unknown_arguments_start_nothing() {
    let dir = std::env::temp_dir().join(format!("relay-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("relay.toml"), soulshale_relay::config::EXAMPLE).unwrap();
    let (code, out) = run(&dir, &["--version"]);
    assert_eq!(code, Some(0));
    assert!(out.starts_with("soulshale-relay "), "{out}");
    for help in ["--help", "-h"] {
        let (code, out) = run(&dir, &[help]);
        assert_eq!(code, Some(0));
        assert!(out.contains("USAGE"), "{out}");
    }
    for args in [
        &["--bogus"][..],
        &["-v"],
        &["run", "--bogus"],
        &["--init-config", "--bogus"],
        &["check-config", "--bogus"],
        &["--version", "--bogus"],
    ] {
        let (code, _) = run(&dir, args);
        assert_eq!(code, Some(2), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
