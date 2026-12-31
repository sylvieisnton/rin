// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::env;
use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=bpf/steer.c");
    println!("cargo::rerun-if-env-changed=CLANG");

    let clang = env::var_os("CLANG").unwrap_or_else(|| "clang".into());
    let architecture = env::var("CARGO_CFG_TARGET_ARCH")?;
    let target = match env::var("CARGO_CFG_TARGET_ENDIAN")?.as_str() {
        "big" => "bpfeb",
        _ => "bpfel",
    };
    let object = PathBuf::from(env::var("OUT_DIR")?).join("steer.o");
    let status = Command::new(clang)
        .args(["-O2", "-g", "-Wall", "-Werror", "-target", target])
        .arg(format!("-I/usr/include/{architecture}-linux-gnu"))
        .args(["-c", "bpf/steer.c", "-o"])
        .arg(object)
        .status()
        .map_err(|error| format!("cannot run clang to build bpf/steer.c: {error}"))?;
    if !status.success() {
        return Err("clang failed to build bpf/steer.c".into());
    }
    Ok(())
}
