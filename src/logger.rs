//! A small logger to standard error (one line per record, no payloads ever).

use log::{Level, LevelFilter, Log, Metadata, Record};

struct Stderr;

impl Log for Stderr {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.level() <= log::max_level()
            && (m.target().starts_with("soulshale_relay") || m.level() <= Level::Warn)
    }

    fn log(&self, r: &Record<'_>) {
        if self.enabled(r.metadata()) {
            eprintln!("[{:<5}] {}", r.level(), r.args());
        }
    }

    fn flush(&self) {}
}

/// Installs the logger with a level name (`info` when unknown).
pub fn init(level: &str) {
    let level = level.parse().unwrap_or(LevelFilter::Info);
    if log::set_logger(&Stderr).is_ok() {
        log::set_max_level(level);
    }
}
