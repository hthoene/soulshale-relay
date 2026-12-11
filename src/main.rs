//! `soulshale-relay`: run the relay, or talk to a running one.

use std::path::PathBuf;
use std::process::ExitCode;

use soulshale_relay::{Config, admin, config, logger};

const USAGE: &str = "\
soulshale-relay - relay for Soulshale tunnels

USAGE:
    soulshale-relay [run] [-c <relay.toml>] [--init-config]
                                                 run the relay; --init-config first writes the
                                                 documented configuration if the file is missing
    soulshale-relay ctl [-c <relay.toml>] <command...>
                                                 send an admin command to the running relay
    soulshale-relay check-config [-c <relay.toml>]
    soulshale-relay example-config               print the documented configuration
    soulshale-relay --version | --help

The configuration defaults to ./relay.toml or $SOULSHALE_RELAY_CONFIG.

ADMIN COMMANDS:
";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = std::env::var_os("SOULSHALE_RELAY_CONFIG")
        .map_or_else(|| PathBuf::from("relay.toml"), PathBuf::from);
    if let Some(i) = args.iter().position(|a| a == "-c" || a == "--config") {
        if let Some(p) = args.get(i + 1) {
            config_path = PathBuf::from(p);
            args.drain(i..=i + 1);
        } else {
            eprintln!("-c needs a file");
            return ExitCode::FAILURE;
        }
    }
    // `--init-config` alone runs the relay too, as the usage says.
    let (command, rest) = match args.first().map(String::as_str) {
        None | Some("--init-config") => ("run", &args[..]),
        Some(c) => (c, &args[1..]),
    };
    match command {
        "run" if rest.iter().all(|a| a == "--init-config") => {
            if !rest.is_empty()
                && let Err(e) = init_config(&config_path)
            {
                eprintln!("{}: {e}", config_path.display());
                return ExitCode::FAILURE;
            }
            run(&config_path)
        }
        "ctl" => ctl(&config_path, rest),
        "check-config" if rest.is_empty() => match Config::load(&config_path) {
            Ok(_) => {
                println!("{}: ok", config_path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        "example-config" if rest.is_empty() => {
            print!("{}", config::EXAMPLE);
            ExitCode::SUCCESS
        }
        "--version" | "-V" if rest.is_empty() => {
            println!("soulshale-relay {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" if rest.is_empty() => {
            print!("{USAGE}{}", admin::HELP);
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{USAGE}{}", admin::HELP);
            ExitCode::from(2)
        }
    }
}

/// Writes the documented configuration to `path` unless a file is already there.
fn init_config(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => file.write_all(config::EXAMPLE.as_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn ctl(config_path: &std::path::Path, words: &[String]) -> ExitCode {
    let socket = match Config::load(config_path) {
        Ok(c) => c.listen.admin_socket,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match admin::send(&socket, &words.join(" ")) {
        Ok(answer) => {
            print!("{answer}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}: {e} (is the relay running?)", socket.display());
            ExitCode::FAILURE
        }
    }
}

fn run(config_path: &std::path::Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "{e}\n(`soulshale-relay example-config > relay.toml` writes a documented one)"
            );
            return ExitCode::FAILURE;
        }
    };
    logger::init(&config.log_level);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let running = match soulshale_relay::start(config, Some(config_path.to_owned())).await {
            Ok(r) => r,
            Err(e) => {
                log::error!("{e}");
                return ExitCode::FAILURE;
            }
        };
        signals(&running.relay).await;
        log::info!("Shutting down");
        running.relay.shutdown.send_replace(true);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        ExitCode::SUCCESS
    })
}

/// Waits for SIGINT or SIGTERM; reloads on SIGHUP.
#[cfg(unix)]
async fn signals(relay: &std::sync::Arc<soulshale_relay::Relay>) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut hup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return,
            _ = term.recv() => return,
            _ = hup.recv() => match relay.reload() {
                Ok(_) => log::info!("Reloaded"),
                Err(e) => log::error!("Reload failed: {e}"),
            },
        }
    }
}

#[cfg(not(unix))]
async fn signals(_relay: &std::sync::Arc<soulshale_relay::Relay>) {
    let _ = tokio::signal::ctrl_c().await;
}
