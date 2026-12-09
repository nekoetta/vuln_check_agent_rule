use std::fs;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{ExecError, ExecResult};

/// Strictly allowlisted strong-isolation containerd runtimes (Chapter 6.4).
/// Standard runc / crun runtimes sharing the host kernel are rejected in code.
const ALLOWED_STRONG_RUNTIMES: [&str; 4] = [
    "io.containerd.kata.v2",
    "io.containerd.kata-clh.v2",
    "io.containerd.kata-fc.v2",
    "io.containerd.runsc.v1",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicTargetConfig {
    pub runtime: RuntimeConfig,
    pub target: TargetConfig,
    pub detector: DetectorConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub containerd_runtime: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default = "default_true")]
    pub use_sudo: bool,
    pub preflight_image: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub name: String,
    pub image: String,
    pub command: Vec<String>,
    pub memory_limit_bytes: u64,
    pub timeout_secs: u64,
    #[serde(default = "default_repeats")]
    pub verify_repeats: usize,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetectorKind {
    ExitCodeNonzero,
    StdoutRegex,
    StderrRegex,
    PanicOrSanitizer,
}

impl DetectorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DetectorKind::ExitCodeNonzero => "exit_code_nonzero",
            DetectorKind::StdoutRegex => "stdout_regex",
            DetectorKind::StderrRegex => "stderr_regex",
            DetectorKind::PanicOrSanitizer => "panic_or_sanitizer",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorConfig {
    pub kind: DetectorKind,
    pub pattern: Option<String>,
}

fn default_namespace() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

fn default_repeats() -> usize {
    3
}

/// Enforce Chapter 6.4 strong isolation runtime allowlist.
pub fn validate_strong_runtime(runtime: &str) -> ExecResult<()> {
    if ALLOWED_STRONG_RUNTIMES.contains(&runtime) {
        Ok(())
    } else {
        Err(ExecError::IsolationRejected(format!(
            "runtime '{runtime}' is not in the strong-isolation allowlist ({})",
            ALLOWED_STRONG_RUNTIMES.join(", ")
        )))
    }
}

impl DynamicTargetConfig {
    pub fn load(path: &Path) -> ExecResult<Self> {
        let raw = fs::read_to_string(path).map_err(|err| {
            ExecError::Config(format!(
                "failed to read dynamic target config '{}': {err}",
                path.display()
            ))
        })?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> ExecResult<()> {
        validate_strong_runtime(&self.runtime.containerd_runtime)?;
        if self.target.name.trim().is_empty() {
            return Err(ExecError::Config("target.name must not be empty".into()));
        }
        if self.target.image.trim().is_empty() {
            return Err(ExecError::Config("target.image must not be empty".into()));
        }
        if self.target.command.is_empty() {
            return Err(ExecError::Config(
                "target.command must contain at least one element".into(),
            ));
        }
        if self.target.memory_limit_bytes < 64 * 1024 * 1024 {
            return Err(ExecError::Config(
                "target.memory_limit_bytes must be at least 64 MiB".into(),
            ));
        }
        if self.target.timeout_secs == 0 {
            return Err(ExecError::Config("target.timeout_secs must be > 0".into()));
        }
        if self.target.verify_repeats == 0 {
            return Err(ExecError::Config(
                "target.verify_repeats must be >= 1".into(),
            ));
        }

        match self.detector.kind {
            DetectorKind::ExitCodeNonzero => {}
            DetectorKind::StdoutRegex | DetectorKind::StderrRegex | DetectorKind::PanicOrSanitizer => {
                let pat = self.detector.pattern.as_deref().ok_or_else(|| {
                    ExecError::Config(format!(
                        "detector.pattern is required for detector kind '{}'",
                        self.detector.kind.as_str()
                    ))
                })?;
                Regex::new(pat)?;
            }
        }
        Ok(())
    }
}
