// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, Write};
use std::process::{Command, Output, Stdio};

use crate::error::ServerError;

pub(super) struct HostCommand {
    program: &'static str,
    arguments: Vec<String>,
    input: Option<String>,
}

impl HostCommand {
    pub(super) fn new<I>(program: &'static str, arguments: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        Self {
            program,
            arguments: arguments.into_iter().map(Into::into).collect(),
            input: None,
        }
    }

    pub(super) fn with_input(mut self, input: String) -> Self {
        self.input = Some(input);
        self
    }

    pub(super) fn run(&self) -> Result<Vec<u8>, ServerError> {
        let output = self
            .output()
            .map_err(|error| self.failed(error.to_string()))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(self.failed(detail));
        }
        Ok(output.stdout)
    }

    fn output(&self) -> io::Result<Output> {
        let mut command = Command::new(self.program);
        command
            .args(&self.arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let Some(input) = &self.input else {
            return command.stdin(Stdio::null()).output();
        };
        let mut child = command.stdin(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes())?;
        }
        child.wait_with_output()
    }

    fn failed(&self, detail: String) -> ServerError {
        ServerError::Host {
            command: format!("{} {}", self.program, self.arguments.join(" ")),
            detail,
        }
    }
}

#[derive(Default)]
pub(super) struct Journal {
    undo: Vec<HostCommand>,
}

impl Journal {
    pub(super) fn apply(
        &mut self,
        change: &HostCommand,
        undo: Option<HostCommand>,
    ) -> Result<(), ServerError> {
        change.run()?;
        self.undo.extend(undo);
        Ok(())
    }

    pub(super) fn roll_back(&mut self) {
        while let Some(command) = self.undo.pop() {
            if let Err(error) = command.run() {
                eprintln!("rin-server: rollback failed: {error}");
            }
        }
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.roll_back();
    }
}
