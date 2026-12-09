use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

use sec_exec_verify::config::DynamicTargetConfig;
use sec_exec_verify::error::{EXIT_ERROR, EXIT_OK, log_stderr};
use sec_exec_verify::runner::{
    run_cleanup, run_extract_targets, run_investigate, run_preflight, run_verify,
};

#[derive(Debug, Parser)]
#[command(
    name = "sec-exec-verify",
    version,
    about = "Isolated microVM dynamic execution verification harness (Stage 11)."
)]
struct Cli {
    /// Path to dynamic-target.toml configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Verify strong microVM isolation (guest kernel != host kernel, non-root).
    Preflight,

    /// Extract high-severity unrefuted findings from static review output and print estimate.
    ExtractTargets {
        /// Path to the static review work directory.
        #[arg(long)]
        work_dir: PathBuf,
    },

    /// Run an isolated investigation microVM with dynamic/poc/<finding_id> mounted RW.
    Investigate {
        /// Path to the review work directory.
        #[arg(long)]
        work_dir: PathBuf,

        /// Review run identifier used for container naming/cleanup.
        #[arg(long)]
        run_id: String,

        /// Finding ID (e.g., B001-F002).
        #[arg(long)]
        finding_id: String,

        /// Optional override command executed inside the investigation microVM.
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Verify reproduction in fresh microVMs with only dynamic/poc/<finding_id> mounted RO.
    Verify {
        /// Path to the review work directory.
        #[arg(long)]
        work_dir: PathBuf,

        /// Review run identifier.
        #[arg(long)]
        run_id: String,

        /// Finding ID (e.g., B001-F002).
        #[arg(long)]
        finding_id: String,
    },

    /// Force-remove any lingering containers/tasks matching sec-exec-<run_id>-*.
    Cleanup {
        /// Review run identifier.
        #[arg(long)]
        run_id: String,
    },
}

fn print_json_and_exit<T: Serialize>(value: &T, code: u8) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(json) => {
            println!("{json}");
            ExitCode::from(code)
        }
        Err(err) => {
            log_stderr("Error", &err.to_string());
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let Some(config_path) = cli.config else {
        log_stderr("Error", "--config <CONFIG> is required");
        return ExitCode::from(EXIT_ERROR);
    };

    let cfg = match DynamicTargetConfig::load(&config_path) {
        Ok(c) => c,
        Err(err) => {
            log_stderr("Error", &err.to_string());
            return err.exit_code();
        }
    };

    match cli.command {
        Commands::Preflight => match run_preflight(&cfg) {
            Ok(rep) => print_json_and_exit(&rep, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::ExtractTargets { work_dir } => match run_extract_targets(&cfg, &work_dir) {
            Ok(targets) => print_json_and_exit(&targets, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Investigate {
            work_dir,
            run_id,
            finding_id,
            command,
        } => match run_investigate(&cfg, &work_dir, &run_id, &finding_id, &command) {
            Ok(rep) => print_json_and_exit(&rep, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Verify {
            work_dir,
            run_id,
            finding_id,
        } => match run_verify(&cfg, &work_dir, &run_id, &finding_id) {
            Ok(entry) => print_json_and_exit(&entry, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Cleanup { run_id } => match run_cleanup(&cfg, &run_id) {
            Ok(rep) => print_json_and_exit(&rep, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
    }
}
