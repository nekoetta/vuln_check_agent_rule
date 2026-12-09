use regex::Regex;

use crate::config::{DetectorConfig, DetectorKind};
use crate::error::ExecResult;
use crate::model::ExecStatus;

#[derive(Debug, Clone)]
pub struct RunObservation {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct DetectorVerdict {
    pub triggered: bool,
    pub signal: String,
}

/// Evaluate the deterministic cheap gate before any agent judgment (Chapter 6.3 Principle 4).
pub fn evaluate_detector(
    cfg: &DetectorConfig,
    obs: &RunObservation,
) -> ExecResult<DetectorVerdict> {
    if obs.timed_out {
        // Timeouts alone are resource/hang conditions and do not count as a confirmed exploit signal.
        return Ok(DetectorVerdict {
            triggered: false,
            signal: "execution timed out".to_string(),
        });
    }

    match cfg.kind {
        DetectorKind::ExitCodeNonzero => {
            let triggered = obs.exit_code.is_some_and(|code| code != 0);
            let signal = match obs.exit_code {
                Some(code) => format!("exit_code={code}"),
                None => "terminated by signal".to_string(),
            };
            Ok(DetectorVerdict { triggered, signal })
        }
        DetectorKind::StdoutRegex => {
            let pat = cfg.pattern.as_deref().unwrap_or("");
            let re = Regex::new(pat)?;
            if let Some(m) = re.find(&obs.stdout) {
                Ok(DetectorVerdict {
                    triggered: true,
                    signal: format!("stdout matched '{}'", truncate_signal(m.as_str())),
                })
            } else {
                Ok(DetectorVerdict {
                    triggered: false,
                    signal: "stdout did not match pattern".to_string(),
                })
            }
        }
        DetectorKind::StderrRegex => {
            let pat = cfg.pattern.as_deref().unwrap_or("");
            let re = Regex::new(pat)?;
            if let Some(m) = re.find(&obs.stderr) {
                Ok(DetectorVerdict {
                    triggered: true,
                    signal: format!("stderr matched '{}'", truncate_signal(m.as_str())),
                })
            } else {
                Ok(DetectorVerdict {
                    triggered: false,
                    signal: "stderr did not match pattern".to_string(),
                })
            }
        }
        DetectorKind::PanicOrSanitizer => {
            let pat = cfg.pattern.as_deref().unwrap_or("");
            let re = Regex::new(pat)?;
            if let Some(m) = re.find(&obs.stderr).or_else(|| re.find(&obs.stdout)) {
                Ok(DetectorVerdict {
                    triggered: true,
                    signal: format!("detector matched '{}'", truncate_signal(m.as_str())),
                })
            } else {
                Ok(DetectorVerdict {
                    triggered: false,
                    signal: format!(
                        "no panic/sanitizer match (exit_code={:?})",
                        obs.exit_code
                    ),
                })
            }
        }
    }
}

/// Aggregate multi-run deterministic outcomes into confirmed / flaky / not_reproduced.
pub fn aggregate_status(attempts: usize, reproductions: usize) -> ExecStatus {
    if attempts > 0 && reproductions == attempts {
        ExecStatus::Confirmed
    } else if reproductions == 0 {
        ExecStatus::NotReproduced
    } else {
        ExecStatus::Flaky
    }
}

fn truncate_signal(s: &str) -> String {
    const MAX_LEN: usize = 80;
    if s.len() <= MAX_LEN {
        s.to_string()
    } else {
        format!("{}...", &s[..MAX_LEN])
    }
}
