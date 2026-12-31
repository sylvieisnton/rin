// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::future;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use rin_server::{Config, Credentials, Grant, Publisher, Relay, ServerError, TlsServer, daemon};
use tokio::runtime::Builder;
use tokio::signal::unix::{Signal, SignalKind, signal};

const USAGE: &str = "usage: rin-server check <config.json>
       rin-server run <config.json>
       rin-server token <config.json> <grant.json>
       rin-server service config
       rin-server service config <config.json>
       rin-server service <start|stop|restart|status|enable|disable|remove>
       rin-server service logs [--follow]
       rin-server --help
       rin-server --version";

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = arguments.iter().map(|argument| argument.to_str()).collect();
    match words.as_slice() {
        [Some("--help" | "-h")] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        [Some("--version" | "-V")] => {
            println!("rin-server {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [Some("check"), _] => report(check(Path::new(&arguments[1]))),
        [Some("run"), _] => report(run(Path::new(&arguments[1]))),
        [Some("token"), _, _] => report(token(Path::new(&arguments[1]), Path::new(&arguments[2]))),
        [Some("service"), Some("config")] => report(show_service()),
        [Some("service"), Some("config"), _] => report(configure_service(Path::new(&arguments[2]))),
        [
            Some("service"),
            Some(action @ ("start" | "stop" | "restart" | "enable" | "disable")),
        ] => report(daemon::control(action).map_err(ServerError::Daemon)),
        [Some("service"), Some("remove")] => report(daemon::remove().map_err(ServerError::Daemon)),
        [Some("service"), Some("status")] => forwarded(daemon::status()),
        [Some("service"), Some("logs")] => forwarded(daemon::logs(false)),
        [Some("service"), Some("logs"), Some("--follow" | "-f")] => forwarded(daemon::logs(true)),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn show_service() -> Result<(), ServerError> {
    print!("{}", daemon::show().map_err(ServerError::Daemon)?);
    Ok(())
}

fn configure_service(path: &Path) -> Result<(), ServerError> {
    let path = path.canonicalize().map_err(|error| ServerError::Io {
        path: path.to_owned(),
        error,
    })?;
    check(&path)?;
    let unit =
        daemon::install(&["run".into(), path.into_os_string()]).map_err(ServerError::Daemon)?;
    println!("wrote {}", unit.display());
    println!(
        "run `rin-server service start`, or `rin-server service restart` if it is already running"
    );
    Ok(())
}

fn forwarded(result: Result<u8, daemon::DaemonError>) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => report(Err(ServerError::Daemon(error))),
    }
}

fn check(path: &Path) -> Result<(), ServerError> {
    let config = Config::load(path)?;
    let credentials = Credentials::load(&config)?;
    TlsServer::new(&config.certificate_file, &config.private_key_file)?;
    Publisher::check(&config, &credentials)?;
    println!("configuration is valid");
    Ok(())
}

fn run(path: &Path) -> Result<(), ServerError> {
    let config = Config::load(path)?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ServerError::Runtime)?;
    runtime.block_on(async {
        let mut interrupt = signal(SignalKind::interrupt()).map_err(ServerError::Runtime)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(ServerError::Runtime)?;
        let hangup = (!hangup_ignored())
            .then(|| signal(SignalKind::hangup()))
            .transpose()
            .map_err(ServerError::Runtime)?;
        let relay = Relay::bind(&config).await?;
        println!("listening on {}", relay.local_addr());
        if let Some(address) = relay.stream_addr() {
            println!("listening for direct streams on {address}");
        }
        if let Some(address) = relay.webtransport_addr() {
            println!("listening for webtransport on {address}");
        }
        if let Some(address) = relay.webrtc_addr() {
            let ports = relay.webrtc_ports();
            println!("listening for webrtc on {ports} ports from {address}");
        }
        relay
            .serve(async move {
                tokio::select! {
                    _ = interrupt.recv() => {}
                    _ = terminate.recv() => {}
                    () = received(hangup) => {}
                }
            })
            .await
    })
}

fn hangup_ignored() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .is_some_and(|mask| mask & 1 != 0)
}

async fn received(signal: Option<Signal>) {
    match signal {
        Some(mut signal) => {
            signal.recv().await;
        }
        None => future::pending().await,
    }
}

fn token(config_path: &Path, grant_path: &Path) -> Result<(), ServerError> {
    let config = Config::load(config_path)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServerError::Clock)?
        .as_secs();
    let mut token = Grant::load(grant_path)?.issue(&config, now)?;
    token.push(b'\n');
    io::stdout().write_all(&token).map_err(ServerError::Runtime)
}

fn report(result: Result<(), ServerError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rin-server: {error}");
            ExitCode::FAILURE
        }
    }
}
