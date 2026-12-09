use std::process::ExitCode;
use thiserror::Error;

/// Exit codes defined in docs/design-spec.md section 4.3.
pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_DISABLED: u8 = 2;
pub const EXIT_UNREADABLE_FILES: u8 = 10;
pub const EXIT_COVERAGE_MISSING: u8 = 20;
pub const EXIT_LINE_MISMATCH: u8 = 21;
pub const EXIT_SECRET_DETECTED: u8 = 22;
pub const EXIT_INGEST_INVALID: u8 = 23;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("git command failed: {0}")]
    Git(String),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("manifest error: {0}")]
    Manifest(String),

    #[error("repository is disabled in configuration")]
    RepositoryDisabled,
}

impl AppError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            AppError::RepositoryDisabled => ExitCode::from(EXIT_DISABLED),
            _ => ExitCode::from(EXIT_ERROR),
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// Emit a structured log line to stderr with severity classification.
pub fn log_stderr(severity: &str, message: &str) {
    let payload = serde_json::json!({
        "severity": severity,
        "message": message,
    });
    eprintln!("{payload}");
}
