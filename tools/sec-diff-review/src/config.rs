use std::fs;
use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewConfig {
    pub repository: RepositoryConfig,
    pub scope: ScopeConfig,
    pub batching: BatchingConfig,
    pub execution: ExecutionConfig,
    pub standards: StandardsConfig,
    #[serde(default)]
    pub suppression_rules: Vec<SuppressionRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryConfig {
    pub name: String,
    pub enabled: bool,
    pub stack: String,
    pub default_base_ref: Option<String>,
    #[serde(default = "default_encoding")]
    pub encoding: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    pub include_extensions: Vec<String>,
    pub context_dirs: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<ExcludeRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludeRule {
    pub glob: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BatchingConfig {
    pub max_diff_bytes: usize,
    pub max_files_per_batch: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConfig {
    pub max_parallel_reviewers: usize,
    pub max_parallel_verifiers: usize,
    #[serde(default = "default_model_tier")]
    pub model_tier: String,
    pub data_egress_scope: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StandardsConfig {
    pub owasp_top10_version: String,
    pub cwe_version: String,
    pub asvs_version: String,
    pub severity_scale: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRule {
    pub id: String,
    pub description: String,
    pub reason: String,
}

fn default_encoding() -> String {
    "utf-8".to_string()
}

fn default_model_tier() -> String {
    "inherit".to_string()
}

impl ReviewConfig {
    pub fn load(path: &Path) -> AppResult<Self> {
        let raw = fs::read_to_string(path).map_err(|err| {
            AppError::Config(format!("failed to read config '{}': {err}", path.display()))
        })?;
        let config: Self = toml::from_str(&raw)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> AppResult<()> {
        if self.repository.name.trim().is_empty() {
            return Err(AppError::Config("repository.name must not be empty".into()));
        }
        if self.batching.max_diff_bytes == 0 {
            return Err(AppError::Config("batching.max_diff_bytes must be > 0".into()));
        }
        if self.batching.max_files_per_batch == 0 {
            return Err(AppError::Config(
                "batching.max_files_per_batch must be > 0".into(),
            ));
        }
        if self.execution.max_parallel_reviewers == 0 || self.execution.max_parallel_verifiers == 0
        {
            return Err(AppError::Config(
                "execution.max_parallel_* must be >= 1".into(),
            ));
        }
        if encoding_rs::Encoding::for_label(self.repository.encoding.as_bytes()).is_none() {
            return Err(AppError::Config(format!(
                "unsupported encoding '{}'",
                self.repository.encoding
            )));
        }
        // Validate exclude globs upfront so bad patterns fail fast.
        self.build_exclude_matcher()?;
        Ok(())
    }

    /// Build compiled glob matchers paired with their configured exclusion reasons.
    pub fn build_exclude_matcher(&self) -> AppResult<CompiledExcludes> {
        let mut builder = GlobSetBuilder::new();
        let mut reasons = Vec::with_capacity(self.scope.exclude.len());
        for rule in &self.scope.exclude {
            let glob = Glob::new(&rule.glob).map_err(|err| {
                AppError::Config(format!("invalid exclude glob '{}': {err}", rule.glob))
            })?;
            builder.add(glob);
            reasons.push(rule.reason.clone());
        }
        let glob_set = builder
            .build()
            .map_err(|err| AppError::Config(format!("failed to compile exclude globs: {err}")))?;
        Ok(CompiledExcludes { glob_set, reasons })
    }

    /// Check whether a repository-relative path matches configured include extensions.
    pub fn matches_extension(&self, rel_path: &str) -> bool {
        if self.scope.include_extensions.is_empty() {
            return true;
        }
        self.scope
            .include_extensions
            .iter()
            .any(|ext| rel_path.ends_with(ext))
    }
}

pub struct CompiledExcludes {
    glob_set: GlobSet,
    reasons: Vec<String>,
}

impl CompiledExcludes {
    /// Return the first matching exclusion reason for the given repository-relative path.
    pub fn matching_reason(&self, rel_path: &str) -> Option<&str> {
        let matches = self.glob_set.matches(rel_path);
        matches
            .first()
            .and_then(|&idx| self.reasons.get(idx))
            .map(String::as_str)
    }
}
