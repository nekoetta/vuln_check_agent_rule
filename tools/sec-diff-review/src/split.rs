use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::config::ReviewConfig;
use crate::error::{AppError, AppResult};
use crate::fs_util::{atomic_write_json, safe_join};
use crate::model::{
    BatchDetail, BatchFileEntry, BatchSummary, CallIndex, ChangeType, EstimateSummary, Manifest,
    RunState, StageStatus, SymbolLocation, TargetFileEntry, TaskStatus,
};

/// Execute stage 4: build a deterministic Rust call index, partition changed files
/// into size-based batches (First-Fit Decreasing), and compute pre-execution estimates.
pub fn run_split(config: &ReviewConfig, work_dir: &Path) -> AppResult<EstimateSummary> {
    let manifest_path = work_dir.join("manifest.json");
    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(&manifest_path).map_err(|err| {
            AppError::Manifest(format!(
                "failed to read manifest '{}': {err}",
                manifest_path.display()
            ))
        })?)?;

    let batches_dir = work_dir.join("batches");
    if batches_dir.exists() {
        fs::remove_dir_all(&batches_dir)?;
    }
    fs::create_dir_all(&batches_dir)?;

    let call_index = build_rust_call_index(work_dir, &manifest.files.target_files)?;
    atomic_write_json(&batches_dir.join("call-index.json"), &call_index)?;

    let grouped = partition_by_size(
        &manifest.files.target_files,
        config.batching.max_diff_bytes,
        config.batching.max_files_per_batch,
    );

    let mut batch_summaries = Vec::with_capacity(grouped.len());
    let mut stage1_states = BTreeMap::new();

    for (idx, mut items) in grouped.into_iter().enumerate() {
        items.sort_by(|a, b| a.path.cmp(&b.path));
        let batch_id = format!("batch-{:03}", idx + 1);
        let batch_rel = format!("batches/{batch_id}.json");
        let total_diff_bytes: usize = items.iter().map(|f| f.diff_bytes).sum();

        let files: Vec<BatchFileEntry> = items
            .iter()
            .map(|entry| {
                let full_path = if entry.change_type == ChangeType::Deleted {
                    None
                } else {
                    Some(format!("source/full/{}", entry.path))
                };
                let diff_path = format!("source/diff/{}.patch", entry.path);
                let referenced_definitions = call_index
                    .file_references
                    .get(&entry.path)
                    .cloned()
                    .unwrap_or_default();

                BatchFileEntry {
                    path: entry.path.clone(),
                    change_type: entry.change_type.clone(),
                    full_path,
                    diff_path,
                    diff_bytes: entry.diff_bytes,
                    added_lines: entry.added_lines,
                    deleted_lines: entry.deleted_lines,
                    referenced_definitions,
                }
            })
            .collect();

        let detail = BatchDetail {
            batch_id: batch_id.clone(),
            total_diff_bytes,
            files,
        };
        atomic_write_json(&work_dir.join(&batch_rel), &detail)?;

        batch_summaries.push(BatchSummary {
            batch_id: batch_id.clone(),
            files: items.into_iter().map(|f| f.path).collect(),
            total_diff_bytes,
            batch_file: batch_rel,
        });
        stage1_states.insert(batch_id, TaskStatus::Pending);
    }

    let batch_count = batch_summaries.len();
    let target_count = manifest.files.target_files.len();
    // Conservative upper-bound estimate for Stage 2 verifiers before Stage 1 runs.
    let estimated_stage2_max = if target_count == 0 {
        0
    } else {
        target_count.max(batch_count) * 2
    };

    manifest.batches = batch_summaries;
    manifest.estimate.batch_count = batch_count;
    manifest.estimate.estimated_stage1_agents = batch_count;
    manifest.estimate.estimated_stage2_agents_max = estimated_stage2_max;

    atomic_write_json(&manifest_path, &manifest)?;

    let state_path = work_dir.join("state.json");
    if state_path.exists() {
        let mut state: RunState = serde_json::from_slice(&fs::read(&state_path)?)?;
        state.stage_split = StageStatus::Completed;
        state.stage1_batches = stage1_states;
        atomic_write_json(&state_path, &state)?;
    }

    Ok(manifest.estimate)
}

/// Partition files deterministically by diff size using First-Fit Decreasing (FFD).
/// Files are sorted by diff_bytes descending, then path ascending for tie-breaking.
fn partition_by_size(
    files: &[TargetFileEntry],
    max_diff_bytes: usize,
    max_files_per_batch: usize,
) -> Vec<Vec<TargetFileEntry>> {
    let mut sorted: Vec<TargetFileEntry> = files.to_vec();
    sorted.sort_by(|a, b| {
        b.diff_bytes
            .cmp(&a.diff_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut bins: Vec<(usize, Vec<TargetFileEntry>)> = Vec::new();

    for entry in sorted {
        let placed = bins.iter_mut().find(|(bytes, items)| {
            items.len() < max_files_per_batch && (*bytes + entry.diff_bytes <= max_diff_bytes)
        });

        match placed {
            Some((bytes, items)) => {
                *bytes += entry.diff_bytes;
                items.push(entry);
            }
            None => {
                bins.push((entry.diff_bytes, vec![entry]));
            }
        }
    }

    bins.into_iter().map(|(_, items)| items).collect()
}

/// Build a deterministic symbol definition and reference index for Rust files.
fn build_rust_call_index(work_dir: &Path, targets: &[TargetFileEntry]) -> AppResult<CallIndex> {
    let def_re = Regex::new(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\S+\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)",
    )
    .expect("valid definition regex");
    let call_re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|::)").expect("valid call regex");

    // Collect Rust source files from both context/ and full/ (deduplicated by relative path).
    let mut source_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    let context_root = work_dir.join("source").join("context");
    if context_root.exists() {
        collect_rs_files(&context_root, &context_root, &mut source_map)?;
    }
    let full_root = work_dir.join("source").join("full");
    if full_root.exists() {
        collect_rs_files(&full_root, &full_root, &mut source_map)?;
    }

    let mut definitions: BTreeMap<String, Vec<SymbolLocation>> = BTreeMap::new();
    for (rel_path, abs_path) in &source_map {
        let Ok(content) = fs::read_to_string(abs_path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            if let Some(caps) = def_re.captures(line)
                && let Some(sym) = caps.get(1)
            {
                let symbol = sym.as_str().to_string();
                definitions
                    .entry(symbol.clone())
                    .or_default()
                    .push(SymbolLocation {
                        symbol,
                        defined_in: rel_path.clone(),
                        line: idx + 1,
                    });
            }
        }
    }

    for locs in definitions.values_mut() {
        locs.sort();
        locs.dedup();
    }

    let mut file_references: BTreeMap<String, Vec<SymbolLocation>> = BTreeMap::new();
    for target in targets {
        if target.change_type == ChangeType::Deleted || !target.path.ends_with(".rs") {
            continue;
        }
        let abs_path = safe_join(&full_root, &target.path)?;
        let Ok(content) = fs::read_to_string(&abs_path) else {
            continue;
        };

        let mut seen_symbols = BTreeSet::new();
        for caps in call_re.captures_iter(&content) {
            if let Some(m) = caps.get(1) {
                seen_symbols.insert(m.as_str().to_string());
            }
        }

        let mut refs: Vec<SymbolLocation> = seen_symbols
            .into_iter()
            .filter_map(|sym| definitions.get(&sym))
            .flat_map(|locs| locs.iter())
            .filter(|loc| loc.defined_in != target.path)
            .cloned()
            .collect();
        refs.sort();
        refs.dedup();

        if !refs.is_empty() {
            file_references.insert(target.path.clone(), refs);
        }
    }

    Ok(CallIndex {
        definitions,
        file_references,
    })
}

fn collect_rs_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
) -> AppResult<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_rs_files(root, &path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.insert(rel.to_string_lossy().replace('\\', "/"), path);
        }
    }
    Ok(())
}
