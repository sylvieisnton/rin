// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use rin_client::{
    ClientError, Config, Requirements, TlsClient, connect, load_credentials, resolve_trust,
};
use tokio::runtime::Builder;

const USAGE: &str = "usage: rin check <config.json>
       rin resolve <config.json>
       rin connect <config.json>
       rin --help
       rin --version";

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = arguments.iter().map(|argument| argument.to_str()).collect();
    match words.as_slice() {
        [Some("--help" | "-h")] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        [Some("--version" | "-V")] => {
            println!("rin {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [Some("check"), _] => report(check(Path::new(&arguments[1]))),
        [Some("resolve"), _] => report(resolve(Path::new(&arguments[1]))),
        [Some("connect"), _] => report(probe(Path::new(&arguments[1]))),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn check(path: &Path) -> Result<(), ClientError> {
    Config::load(path)?;
    println!("configuration is valid");
    Ok(())
}

fn resolve(path: &Path) -> Result<(), ClientError> {
    let config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let tls = TlsClient::new(config.ca_file.as_deref())?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    let trust = runtime.block_on(resolve_trust(&config, &tls))?;
    println!(
        "endpoint: {}{}",
        trust.endpoint.origin(),
        trust.endpoint.path()
    );
    println!(
        "identity: {}",
        if trust.document.is_some() {
            "verified from discovery"
        } else {
            "pinned"
        }
    );
    Ok(())
}

fn probe(path: &Path) -> Result<(), ClientError> {
    let config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let tls = TlsClient::new(config.ca_file.as_deref())?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    runtime.block_on(async {
        let trust = resolve_trust(&config, &tls).await?;
        let session = connect(&config, &trust, &tls, &Requirements::default()).await?;
        println!("session established");
        println!("features: {:#06x}", session.features());
        session.close().await
    })
}

fn report(result: Result<(), ClientError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rin: {error}");
            ExitCode::FAILURE
        }
    }
}
