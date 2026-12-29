// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::process::{Command, Stdio};

use crate::error::ClientError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCommand {
    program: &'static str,
    arguments: Vec<String>,
}

impl HostCommand {
    pub fn new<I>(program: &'static str, arguments: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        Self {
            program,
            arguments: arguments.into_iter().map(Into::into).collect(),
        }
    }

    pub fn run(&self) -> Result<(), ClientError> {
        let failed = |message| ClientError::HostCommand {
            command: format!("{} {}", self.program, self.arguments.join(" ")),
            message,
        };
        let output = Command::new(self.program)
            .args(&self.arguments)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| failed(error.to_string()))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(failed(stderr.trim().to_owned()))
    }
}

#[derive(Debug, Default)]
pub struct Journal {
    undo: Vec<HostCommand>,
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply(
        &mut self,
        change: HostCommand,
        undo: Option<HostCommand>,
    ) -> Result<(), ClientError> {
        change.run()?;
        if let Some(undo) = undo
            && !self.undo.contains(&undo)
        {
            self.undo.push(undo);
        }
        Ok(())
    }

    pub fn contains(&self, undo: &HostCommand) -> bool {
        self.undo.contains(undo)
    }

    pub fn revert(&mut self, undo: &HostCommand) -> Result<(), ClientError> {
        let Some(position) = self.undo.iter().position(|recorded| recorded == undo) else {
            return Ok(());
        };
        self.undo.remove(position).run()
    }

    pub fn rollback(&mut self) {
        while let Some(undo) = self.undo.pop() {
            if let Err(error) = undo.run() {
                eprintln!("rin: cannot undo a host change: {error}");
            }
        }
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.rollback();
    }
}
