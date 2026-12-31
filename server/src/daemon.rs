// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, ExitStatus};

pub const UNIT_NAME: &str = "rin-server.service";
const UNIT_DIRECTORY: &str = "/etc/systemd/system";
const UNIT_MODE: u32 = 0o644;

#[derive(Debug)]
pub enum DaemonError {
    Io {
        path: PathBuf,
        error: io::Error,
    },
    Command {
        program: &'static str,
        error: io::Error,
    },
    Failed {
        program: &'static str,
        status: ExitStatus,
    },
    UnsupportedArgument {
        argument: OsString,
    },
    NotConfigured,
}

impl fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(formatter, "{}: {error}", path.display()),
            Self::Command { program, error } => write!(formatter, "cannot run {program}: {error}"),
            Self::Failed { program, status } => write!(formatter, "{program} failed: {status}"),
            Self::UnsupportedArgument { argument } => write!(
                formatter,
                "{argument:?} cannot be written to a service unit"
            ),
            Self::NotConfigured => formatter
                .write_str("the service is not configured; run `rin-server service config` first"),
        }
    }
}

impl std::error::Error for DaemonError {}

pub fn install(arguments: &[OsString]) -> Result<PathBuf, DaemonError> {
    let executable = std::env::current_exe().map_err(|error| DaemonError::Io {
        path: PathBuf::from("/proc/self/exe"),
        error,
    })?;
    let mut command = quote(executable.into_os_string())?;
    for argument in arguments {
        command.push(' ');
        command.push_str(&quote(argument.clone())?);
    }
    let path = unit_path();
    write_unit(&path, &unit(&command))?;
    systemctl(&["daemon-reload"])?;
    Ok(path)
}

pub fn show() -> Result<String, DaemonError> {
    let path = configured()?;
    fs::read_to_string(&path).map_err(|error| DaemonError::Io { path, error })
}

pub fn control(action: &str) -> Result<(), DaemonError> {
    configured()?;
    systemctl(&[action, UNIT_NAME])
}

pub fn status() -> Result<u8, DaemonError> {
    configured()?;
    forward("systemctl", &["status", "--no-pager", UNIT_NAME])
}

pub fn logs(follow: bool) -> Result<u8, DaemonError> {
    let mut arguments = vec!["--unit", UNIT_NAME];
    if follow {
        arguments.push("--follow");
    }
    forward("journalctl", &arguments)
}

pub fn remove() -> Result<(), DaemonError> {
    let path = configured()?;
    systemctl(&["disable", "--now", UNIT_NAME])?;
    fs::remove_file(&path).map_err(|error| DaemonError::Io { path, error })?;
    systemctl(&["daemon-reload"])
}

fn unit(command: &str) -> String {
    format!(
        "[Unit]
Description=rin relay
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
ExecStart=:{command}
Restart=always
RestartSec=5
NoNewPrivileges=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"
    )
}

fn quote(argument: OsString) -> Result<String, DaemonError> {
    let text = match argument.into_string() {
        Ok(text) if !text.chars().any(char::is_control) => text,
        Ok(text) => {
            return Err(DaemonError::UnsupportedArgument {
                argument: text.into(),
            });
        }
        Err(argument) => return Err(DaemonError::UnsupportedArgument { argument }),
    };
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!("\"{escaped}\""))
}

fn unit_path() -> PathBuf {
    Path::new(UNIT_DIRECTORY).join(UNIT_NAME)
}

fn configured() -> Result<PathBuf, DaemonError> {
    let path = unit_path();
    match path.try_exists() {
        Ok(true) => Ok(path),
        Ok(false) => Err(DaemonError::NotConfigured),
        Err(error) => Err(DaemonError::Io { path, error }),
    }
}

fn write_unit(path: &Path, contents: &str) -> Result<(), DaemonError> {
    let staging = path.with_extension(format!("service.{}", process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(UNIT_MODE)
        .open(&staging)
        .map_err(|error| DaemonError::Io {
            path: staging.clone(),
            error,
        })?;
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&staging, path));
    written.map_err(|error| {
        let _ = fs::remove_file(&staging);
        DaemonError::Io {
            path: path.to_owned(),
            error,
        }
    })
}

fn systemctl(arguments: &[&str]) -> Result<(), DaemonError> {
    let status = run("systemctl", arguments)?;
    if status.success() {
        return Ok(());
    }
    Err(DaemonError::Failed {
        program: "systemctl",
        status,
    })
}

fn forward(program: &'static str, arguments: &[&str]) -> Result<u8, DaemonError> {
    let status = run(program, arguments)?;
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .ok_or(DaemonError::Failed { program, status })
}

fn run(program: &'static str, arguments: &[&str]) -> Result<ExitStatus, DaemonError> {
    Command::new(program)
        .args(arguments)
        .status()
        .map_err(|error| DaemonError::Command { program, error })
}
