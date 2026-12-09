use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;

use sec_diff_review::blame::run_blame;
use sec_diff_review::cleanup::run_cleanup;
use sec_diff_review::config::ReviewConfig;
use sec_diff_review::context::run_context;
use sec_diff_review::dispatch::{run_dispatch, run_ingest};
use sec_diff_review::error::{EXIT_ERROR, EXIT_OK, log_stderr};
use sec_diff_review::merge::run_merge;
use sec_diff_review::prepare::run_prepare;
use sec_diff_review::report::run_report;
use sec_diff_review::split::run_split;
use sec_diff_review::verify::{VerifyMode, run_verify};

#[derive(Debug, Parser)]
#[command(
    name = "sec-diff-review",
    version,
    about = "Deterministic preprocessing, mechanical verification, and reporting CLI for release diff security reviews."
)]
struct Cli {
    /// Path to sec-review.toml configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Path to the private work directory for this review run.
    #[arg(long, global = true)]
    work_dir: Option<PathBuf>,

    /// Path to the target Git repository (defaults to current working directory).
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliVerifyMode {
    Stage1,
    Final,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Fix revisions, normalize changed release files and diffs, and create manifest.json.
    Prepare {
        /// Base Git reference (falls back to repository.default_base_ref in config).
        #[arg(long)]
        base: Option<String>,

        /// Release Git reference to review.
        #[arg(long)]
        release: String,

        /// Optional explicit run identifier.
        #[arg(long)]
        run_id: Option<String>,
    },

    /// Export configured unchanged context directories as read-only UTF-8 copies.
    Context,

    /// Build call index, partition changed files into deterministic size-based batches, and print estimate.
    Split,

    /// Dispatch pending tasks for Stage 1 or Stage 2 (generating isolated Stage 2 inputs).
    Dispatch {
        /// Review stage: 1 (batch review) or 2 (independent verification).
        #[arg(long)]
        stage: u8,
    },

    /// Validate a subagent output JSON, persist it atomically, and update state.json.
    Ingest {
        /// Review stage: 1 or 2.
        #[arg(long)]
        stage: u8,

        /// Task identifier (batch-NNN for Stage 1, BNNN-FNNN for Stage 2).
        #[arg(long)]
        task_id: String,

        /// Path to the JSON file produced by the subagent.
        #[arg(long)]
        input: PathBuf,
    },

    /// Run mechanical checks (coverage, original_line matching, and 0-secret scan).
    Verify {
        /// Verification mode: stage1 or final.
        #[arg(long, value_enum)]
        mode: CliVerifyMode,
    },

    /// Deduplicate findings mechanically and attach Stage 2 verification verdicts.
    Merge,

    /// Attribute each merged finding to the commit that introduced the line.
    Blame,

    /// Generate single-file HTML report and CSV summary.
    Report,

    /// Safely remove sensitive source copies while preserving audit artifacts and reports.
    Cleanup,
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
    let Some(work_dir) = cli.work_dir else {
        log_stderr("Error", "--work-dir <WORK_DIR> is required");
        return ExitCode::from(EXIT_ERROR);
    };

    let config = match ReviewConfig::load(&config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            log_stderr("Error", &err.to_string());
            return err.exit_code();
        }
    };

    match cli.command {
        Commands::Prepare {
            base,
            release,
            run_id,
        } => {
            let Some(base_ref) = base.or_else(|| config.repository.default_base_ref.clone()) else {
                log_stderr(
                    "Error",
                    "base ref is required via --base or repository.default_base_ref",
                );
                return ExitCode::from(EXIT_ERROR);
            };

            match run_prepare(
                &config,
                &cli.repo,
                &work_dir,
                &base_ref,
                &release,
                run_id.as_deref(),
            ) {
                Ok(outcome) => print_json_and_exit(&outcome.manifest.estimate, outcome.exit_code),
                Err(err) => {
                    log_stderr("Error", &err.to_string());
                    err.exit_code()
                }
            }
        }
        Commands::Context => match run_context(&config, &cli.repo, &work_dir) {
            Ok(summary) => print_json_and_exit(&summary, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Split => match run_split(&config, &work_dir) {
            Ok(estimate) => print_json_and_exit(&estimate, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Dispatch { stage } => match run_dispatch(&config, &work_dir, stage) {
            Ok(resp) => print_json_and_exit(&resp, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Ingest {
            stage,
            task_id,
            input,
        } => match run_ingest(&work_dir, stage, &task_id, &input) {
            Ok(outcome) => print_json_and_exit(&outcome, outcome.exit_code),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Verify { mode } => {
            let verify_mode = match mode {
                CliVerifyMode::Stage1 => VerifyMode::Stage1,
                CliVerifyMode::Final => VerifyMode::Final,
            };
            match run_verify(&work_dir, verify_mode) {
                Ok(report) => print_json_and_exit(&report, report.exit_code),
                Err(err) => {
                    log_stderr("Error", &err.to_string());
                    err.exit_code()
                }
            }
        }
        Commands::Merge => match run_merge(&work_dir) {
            Ok(summary) => print_json_and_exit(&summary, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Blame => match run_blame(&cli.repo, &work_dir) {
            Ok(summary) => print_json_and_exit(&summary, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Report => match run_report(&work_dir) {
            Ok(summary) => print_json_and_exit(&summary, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
        Commands::Cleanup => match run_cleanup(&work_dir) {
            Ok(summary) => print_json_and_exit(&summary, EXIT_OK),
            Err(err) => {
                log_stderr("Error", &err.to_string());
                err.exit_code()
            }
        },
    }
}
