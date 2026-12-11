pub mod cli;
pub mod cli_ux;
pub mod completions;
pub mod config;
pub mod demo;
pub mod doctor;
pub mod engines;
pub mod error;
pub mod hardware;
pub mod keys;
pub mod recovery;
pub mod secrets;
pub mod sources;
pub mod storage;
pub mod systemd;
pub mod types;

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

use crate::config::{Config, expand_path};
use crate::types::{GlobalStatus, ProfileSummary};
use walkdir::WalkDir;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Computes a complete live status snapshot suitable for CLI display and ArchKeeper `--json` integration.
pub fn collect_global_status(cfg: &Config) -> GlobalStatus {
    let connected = hardware::detect_connected_tokens();
    let keys = keys::evaluate_keys(cfg, &connected);
    let storages = storage::evaluate_storages(cfg);
    let pending_sync_count = storage::load_pending_queue().map(|q| q.len()).unwrap_or(0);

    let profiles = cfg
        .profiles
        .iter()
        .map(|p| {
            let mut existing_paths = 0usize;
            let mut estimated_bytes = 0u64;
            for raw in &p.paths {
                let resolved = expand_path(raw, None);
                if resolved.exists() {
                    existing_paths += 1;
                    estimated_bytes =
                        estimated_bytes.saturating_add(estimate_path_size(&resolved, &p.excludes));
                }
            }
            ProfileSummary {
                id: p.id.clone(),
                description: p.description.clone(),
                engine: p.engine,
                keys: p.keys.clone(),
                storages: p.storages.clone(),
                existing_paths,
                total_paths: p.paths.len(),
                estimated_bytes,
            }
        })
        .collect();

    GlobalStatus {
        version: version().to_string(),
        config_path: Config::default_config_path().display().to_string(),
        connected_tokens: connected,
        keys,
        storages,
        profiles,
        pending_sync_count,
    }
}

fn estimate_path_size(path: &std::path::Path, excludes: &[String]) -> u64 {
    if path.is_file() {
        return path.metadata().map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    for entry in WalkDir::new(path).max_depth(6).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy();
        if excludes.iter().any(|ex| name == ex.as_str()) {
            continue;
        }
        if entry.file_type().is_file()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}
