use std::process::ExitCode;
use thiserror::Error;

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
/// Refused execution because a strong isolation runtime (Kata / gVisor) was not verified.
pub const EXIT_ISOLATION_REJECTED: u8 = 30;

#[derive(Debug, Error)]
pub enum ExecError {
    #[error("isolation check rejected: {0}")]
    IsolationRejected(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("container runtime command failed: {0}")]
    Runtime(String),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),
}

impl ExecError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            ExecError::IsolationRejected(_) => ExitCode::from(EXIT_ISOLATION_REJECTED),
            _ => ExitCode::from(EXIT_ERROR),
        }
    }
}

pub type ExecResult<T> = Result<T, ExecError>;

pub fn log_stderr(severity: &str, message: &str) {
    let payload = serde_json::json!({
        "severity": severity,
        "message": message,
    });
    eprintln!("{payload}");
}
