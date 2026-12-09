use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::{RuntimeConfig, validate_strong_runtime};
use crate::detector::RunObservation;
use crate::error::{ExecError, ExecResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
}

impl MountMode {
    fn as_ctr_option(&self) -> &'static str {
        match self {
            MountMode::ReadOnly => "rbind:ro",
            MountMode::ReadWrite => "rbind:rw",
        }
    }
}

pub struct CtrRunSpec<'a> {
    pub container_id: &'a str,
    pub image: &'a str,
    pub memory_limit_bytes: Option<u64>,
    pub poc_host_dir: Option<&'a Path>,
    pub poc_mount_mode: MountMode,
    pub command: &'a [String],
    pub timeout_secs: u64,
}

/// Build a base `ctr` command targeting the configured namespace.
fn base_ctr_command(rt: &RuntimeConfig) -> Command {
    if rt.use_sudo {
        let mut cmd = Command::new("sudo");
        cmd.args(["ctr", "-n", &rt.namespace]);
        cmd
    } else {
        let mut cmd = Command::new("ctr");
        cmd.args(["-n", &rt.namespace]);
        cmd
    }
}

/// Sanitize an identifier component so container IDs follow strict naming rules
/// (`[A-Za-z0-9-]`) for reliable bulk cleanup.
pub fn sanitize_id_part(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

pub fn container_prefix(run_id: &str) -> String {
    format!("sec-exec-{}-", sanitize_id_part(run_id))
}

/// Execute a single ephemeral microVM via `ctr run --rm --runtime <strong_runtime>`.
/// Always enforces strong runtime validation, network isolation (no network attached),
/// optional memory limit, and strict timeout with forced cleanup on expiry.
pub fn run_isolated_microvm(
    rt: &RuntimeConfig,
    spec: &CtrRunSpec<'_>,
) -> ExecResult<RunObservation> {
    validate_strong_runtime(&rt.containerd_runtime)?;

    let mut cmd = base_ctr_command(rt);
    cmd.args(["run", "--rm", "--runtime", &rt.containerd_runtime]);

    if let Some(mem) = spec.memory_limit_bytes {
        cmd.args(["--memory-limit", &mem.to_string()]);
    }

    if let Some(poc_dir) = spec.poc_host_dir {
        let abs = std::fs::canonicalize(poc_dir).unwrap_or_else(|_| poc_dir.to_path_buf());
        let mount_arg = format!(
            "type=bind,src={},dst=/poc,options={}",
            abs.display(),
            spec.poc_mount_mode.as_ctr_option()
        );
        cmd.args(["--mount", &mount_arg]);
    }

    cmd.arg(spec.image);
    cmd.arg(spec.container_id);
    if !spec.command.is_empty() {
        cmd.args(spec.command);
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| ExecError::Runtime(format!("failed to spawn ctr: {err}")))?;

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs);
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait()? {
            Some(status) => break status.code(),
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = force_remove_container(rt, spec.container_id);
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };

    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut stdout);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }

    Ok(RunObservation {
        exit_code,
        timed_out,
        stdout,
        stderr,
    })
}

/// Force-kill and remove a single container/task by ID.
pub fn force_remove_container(rt: &RuntimeConfig, container_id: &str) -> ExecResult<()> {
    let _ = base_ctr_command(rt)
        .args(["tasks", "kill", "-s", "SIGKILL", container_id])
        .output();
    let _ = base_ctr_command(rt)
        .args(["tasks", "delete", "-f", container_id])
        .output();
    let _ = base_ctr_command(rt)
        .args(["containers", "rm", container_id])
        .output();
    Ok(())
}

/// List and force-remove all containers/tasks matching `sec-exec-<run_id>-`.
pub fn cleanup_by_prefix(rt: &RuntimeConfig, prefix: &str) -> ExecResult<Vec<String>> {
    let output = base_ctr_command(rt)
        .args(["containers", "ls", "-q"])
        .output()
        .map_err(|err| ExecError::Runtime(format!("failed to list containers: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ExecError::Runtime(format!(
            "ctr containers ls failed: {}",
            stderr.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut removed = Vec::new();
    for id in stdout.lines().map(str::trim).filter(|s| s.starts_with(prefix)) {
        force_remove_container(rt, id)?;
        removed.push(id.to_string());
    }
    Ok(removed)
}

/// Read the host Linux kernel release string (`uname -r`).
pub fn host_kernel_release() -> ExecResult<String> {
    let out = Command::new("uname")
        .arg("-r")
        .output()
        .map_err(|err| ExecError::Runtime(format!("failed to run uname -r: {err}")))?;
    if !out.status.success() {
        return Err(ExecError::Runtime("uname -r exited non-zero".into()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}
