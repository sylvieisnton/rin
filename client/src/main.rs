// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use rin_client::{ClientError, Config};

const USAGE: &str = "usage: rin check <config.json>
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
        [Some("check"), _] => match check(Path::new(&arguments[1])) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("rin: {error}");
                ExitCode::FAILURE
            }
        },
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
