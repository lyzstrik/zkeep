use crate::config::SourceConfig;
use crate::error::{Result, ZkeepError};
use crate::sources::{SourceExportSummary, SourceProvider, sanitize_filename, write_ram_file};
use crate::types::SourceKind;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Generic pluggable command source that executes an arbitrary export tool
/// (e.g. `1password` (`op`), `pass`, `pg_dump`, custom exporter), captures stdout
/// strictly into `/dev/shm` RAM, and lets `VaultEngine` encrypt it with `age` PQ.
pub struct CommandSource {
    command: Vec<String>,
    output_name: String,
}

impl CommandSource {
    pub fn new(cfg: &SourceConfig) -> Result<Self> {
        if cfg.command.is_empty() || cfg.command[0].trim().is_empty() {
            return Err(ZkeepError::Config(
                "command source requires a non-empty `command` array".into(),
            ));
        }
        let output_name = sanitize_filename(
            cfg.output_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("export.dat"),
        );
        Ok(Self {
            command: cfg.command.clone(),
            output_name,
        })
    }
}

impl SourceProvider for CommandSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Command
    }

    fn export_to_ram(&self, ram_dir: &Path) -> Result<SourceExportSummary> {
        let program = &self.command[0];
        let args = &self.command[1..];
        let out = Command::new(program)
            .args(args)
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .stdout(Stdio::piped())
            .output()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ZkeepError::ExternalTool {
                        tool: program.clone(),
                        hint: format!("ensure '{program}' is installed and in PATH"),
                    }
                } else {
                    ZkeepError::Io(e)
                }
            })?;

        if !out.status.success() {
            return Err(ZkeepError::Engine(format!(
                "source command '{}' exited with {}",
                program, out.status
            )));
        }

        let buf = Zeroizing::new(out.stdout);
        if buf.is_empty() {
            return Err(ZkeepError::Engine(format!(
                "source command '{}' produced empty stdout; refusing to archive",
                program
            )));
        }

        let dest = ram_dir.join(&self.output_name);
        write_ram_file(&dest, &buf)?;
        Ok(SourceExportSummary {
            files_exported: 1,
            total_bytes: buf.len() as u64,
            detail: format!("command '{}' -> {}", program, self.output_name),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_source_exports_stdout_to_ram_dir() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = SourceConfig::new(SourceKind::Command);
        cfg.command = vec!["sh".into(), "-c".into(), "printf '{\"ok\":true}'".into()];
        cfg.output_name = Some("vault.json".into());
        let src = CommandSource::new(&cfg).unwrap();
        let summary = src.export_to_ram(temp.path()).unwrap();
        assert_eq!(summary.files_exported, 1);
        assert_eq!(
            std::fs::read_to_string(temp.path().join("vault.json")).unwrap(),
            "{\"ok\":true}"
        );
    }
}
