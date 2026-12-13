use crate::output::checklist::generate_restore_checklist;
use crate::output::script::generate_backup_script;
use crate::scanner::traversal::{
    Classification, ScanOptions, ScanSummary, ScannedItem, scan_directory, summarize_items,
};
use rmcp::handler::server::wrapper::Json;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{ServiceExt, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Serialize, Deserialize, JsonSchema, Default)]
pub struct ScanParams {
    /// The directory to scan. Defaults to the server user's home directory
    /// when empty or omitted — never to the server working directory.
    pub path: Option<String>,
    /// Optional path to a custom .nix-migrate-ignore file. By default, the
    /// scanner looks for that file in the scan root.
    pub ignore_file: Option<String>,
    /// Stop after emitting this many records and mark the result truncated.
    pub max_items: Option<usize>,
    /// Maximum traversal depth below the scan root (root is depth 0).
    pub max_depth: Option<usize>,
    /// Fail the scan on the first traversal error instead of returning
    /// partial results with an `errors` list.
    pub strict: Option<bool>,
    /// Replace Secrets paths in the returned items with placeholders. The
    /// stored scan keeps the real paths so script generation by `scan_id`
    /// still works; use this when exploring a scan you do not want to
    /// disclose to the client.
    pub redact_secrets: Option<bool>,
    /// Number of leading records to skip in the response (pagination).
    pub offset: Option<usize>,
    /// Maximum number of records to return this call (pagination).
    pub limit: Option<usize>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ScanResult {
    /// Identifier of the stored scan session. Pass this to
    /// `generate_backup_script` / `generate_restore_checklist` instead of
    /// echoing the items back.
    pub scan_id: String,
    /// Canonical scan root.
    pub root: String,
    /// Total scan records, before pagination.
    pub total_items: usize,
    /// Records returned in this response, after pagination.
    pub returned_items: usize,
    /// Classification counts for the whole stored scan.
    pub summary: ScanSummary,
    /// Traversal errors collected during the scan (empty in strict mode,
    /// which fails instead).
    pub errors: Vec<String>,
    /// Whether the scan stopped early because `max_items` was reached.
    pub truncated: bool,
    /// Scanned and classified items (one page, when paginating).
    pub items: Vec<ScannedItem>,
}

#[derive(Serialize, Deserialize, JsonSchema, Default)]
pub struct BackupParams {
    /// Preferred: the `scan_id` returned by `scan_home`. The server uses
    /// the stored scan, so items are never echoed through the client.
    pub scan_id: Option<String>,
    /// Deprecated fallback: items previously returned by `scan_home`.
    /// Prefer `scan_id`; when both are given, `scan_id` wins and `items`
    /// is ignored.
    pub items: Option<Vec<ScannedItem>>,
}

/// The latest scan kept in memory for `scan_id` lookups. Only one scan is
/// retained: a new `scan_home` replaces it. Nothing is written to disk.
#[derive(Debug)]
struct StoredScan {
    id: String,
    items: Vec<ScannedItem>,
}

#[derive(Debug, Default)]
struct ScanSessionState {
    next_id: u64,
    current: Option<StoredScan>,
}

#[derive(Debug, Clone, Default)]
pub struct NixMigrateServer {
    session: Arc<Mutex<ScanSessionState>>,
}

impl NixMigrateServer {
    fn lock_session(&self) -> Result<MutexGuard<'_, ScanSessionState>, String> {
        self.session
            .lock()
            .map_err(|_| "scan session lock was poisoned".to_string())
    }

    fn store_scan(&self, items: Vec<ScannedItem>) -> Result<String, String> {
        let mut state = self.lock_session()?;
        state.next_id += 1;
        let id = format!("scan-{}", state.next_id);
        state.current = Some(StoredScan {
            id: id.clone(),
            items,
        });
        Ok(id)
    }

    fn resolve_items(&self, params: &BackupParams) -> Result<Vec<ScannedItem>, String> {
        if let Some(scan_id) = params.scan_id.as_deref().filter(|id| !id.is_empty()) {
            let state = self.lock_session()?;
            return match &state.current {
                Some(stored) if stored.id == scan_id => Ok(stored.items.clone()),
                _ => Err(format!(
                    "unknown or expired scan_id '{scan_id}': run scan_home first \
                     (only the most recent scan is retained), or pass items explicitly"
                )),
            };
        }
        params.items.clone().ok_or_else(|| {
            "provide scan_id from scan_home (preferred) or pass items explicitly".to_string()
        })
    }
}

/// Replaces Secrets paths (and symlink targets) with placeholders.
pub(crate) fn redact_secret_paths(items: &mut [ScannedItem]) {
    let mut index = 0;
    for item in items
        .iter_mut()
        .filter(|item| item.classification == Classification::Secrets)
    {
        index += 1;
        let placeholder = format!("[redacted-secret-{index}]");
        item.path = placeholder.clone();
        item.relative_path = placeholder;
        item.target = None;
    }
}

/// Parses the `NIX_MIGRATE_ALLOWED_ROOTS` environment value (a
/// platform-separated path list) into canonical roots where possible.
fn parse_allowed_roots(value: &std::ffi::OsString) -> Vec<PathBuf> {
    std::env::split_paths(value)
        .filter(|path| !path.as_os_str().is_empty())
        .map(|path| std::fs::canonicalize(&path).unwrap_or(path))
        .collect()
}

fn allowed_roots() -> Vec<PathBuf> {
    match std::env::var_os("NIX_MIGRATE_ALLOWED_ROOTS") {
        Some(value) => parse_allowed_roots(&value),
        None => Vec::new(),
    }
}

fn ensure_path_allowed(root: &Path) -> Result<(), String> {
    let roots = allowed_roots();
    if roots.is_empty() {
        return Ok(());
    }
    if roots.iter().any(|allowed| root.starts_with(allowed)) {
        Ok(())
    } else {
        Err(format!(
            "scan path {root:?} is outside the allowed roots configured via NIX_MIGRATE_ALLOWED_ROOTS"
        ))
    }
}

#[tool_router(server_handler)]
impl NixMigrateServer {
    /// Create a new server instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans a directory and classifies all non-managed files versus Nix-managed files.
    #[tool(
        name = "scan_home",
        description = "Scan a directory and classify files by Nix-management state and category. Returns summary counts and the stored scan_id for follow-up tool calls.",
        annotations(
            title = "Scan directory",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn scan_home(
        &self,
        params: rmcp::handler::server::wrapper::Parameters<ScanParams>,
    ) -> Result<Json<ScanResult>, String> {
        let params = params.0;
        let requested_path = match params.path.as_deref().filter(|p| !p.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
                "no scan path given and HOME is not set; pass an explicit path".to_string()
            })?,
        };

        if let Some(max_depth) = params.max_depth
            && max_depth == 0
        {
            return Err("max_depth must be at least 1".to_string());
        }

        // Pre-check the allowed-roots policy against the canonical root.
        let canonical_root = std::fs::canonicalize(&requested_path).map_err(|error| {
            format!(
                "Failed to resolve scan path {:?}: {}",
                requested_path, error
            )
        })?;
        ensure_path_allowed(&canonical_root)?;

        let ignore_file = params
            .ignore_file
            .as_deref()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        let options = ScanOptions {
            max_depth: params.max_depth,
            max_items: params.max_items,
            strict: params.strict.unwrap_or(false),
            prune_subtrees: true,
        };

        let outcome = tokio::task::spawn_blocking(move || {
            scan_directory(&requested_path, ignore_file.as_deref(), &options)
        })
        .await
        .map_err(|error| format!("Scanner task failed: {error}"))?
        .map_err(|error| format!("Failed to scan {:?}: {}", canonical_root, error))?;

        let summary = summarize_items(&outcome.items);
        let total_items = outcome.items.len();
        let scan_id = self.store_scan(outcome.items.clone())?;

        let offset = params.offset.unwrap_or(0).min(total_items);
        let end = match params.limit {
            Some(limit) => offset.saturating_add(limit).min(total_items),
            None => total_items,
        };
        let mut page = outcome.items[offset..end].to_vec();
        if params.redact_secrets.unwrap_or(false) {
            redact_secret_paths(&mut page);
        }
        let returned_items = page.len();

        Ok(Json(ScanResult {
            scan_id,
            root: outcome.root.to_string_lossy().to_string(),
            total_items,
            returned_items,
            summary,
            errors: outcome.errors,
            truncated: outcome.truncated,
            items: page,
        }))
    }

    /// Generates a bash backup script targeting the scanned files.
    #[tool(
        name = "generate_backup_script",
        description = "Generate a bash script to back up unmanaged configurations, secrets and data. Pass the scan_id from scan_home instead of echoing items.",
        annotations(
            title = "Generate backup script",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn get_backup_script(
        &self,
        params: rmcp::handler::server::wrapper::Parameters<BackupParams>,
    ) -> Result<CallToolResult, String> {
        let items = self.resolve_items(&params.0)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            generate_backup_script(&items),
        )]))
    }

    /// Generates a Markdown restoration checklist for the scanned files.
    #[tool(
        name = "generate_restore_checklist",
        description = "Generate a Markdown checklist detailing what was backed up and manual restoration steps. Pass the scan_id from scan_home instead of echoing items.",
        annotations(
            title = "Generate restore checklist",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    pub async fn get_restore_checklist(
        &self,
        params: rmcp::handler::server::wrapper::Parameters<BackupParams>,
    ) -> Result<CallToolResult, String> {
        let items = self.resolve_items(&params.0)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            generate_restore_checklist(&items),
        )]))
    }
}

/// Runs the Nix Migrate MCP Server over stdio.
pub async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let server = NixMigrateServer::new();
    let service = server
        .serve((tokio::io::stdin(), tokio::io::stdout()))
        .await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::traversal::{Classification, Confidence};

    fn item(classification: Classification, path: &str) -> ScannedItem {
        ScannedItem {
            path: path.to_string(),
            path_is_utf8: true,
            relative_path: path.trim_start_matches('/').to_string(),
            target: None,
            classification,
            confidence: Confidence::Medium,
            collapsed: false,
            entry_count: 1,
            subtree_size: 0,
            is_dir: false,
            is_file: true,
            is_symlink: false,
            size: 0,
            description: None,
        }
    }

    #[test]
    fn scan_path_is_optional_in_json() -> Result<(), serde_json::Error> {
        let params: ScanParams = serde_json::from_str("{}")?;
        assert!(params.path.is_none());
        assert!(params.ignore_file.is_none());
        Ok(())
    }

    #[test]
    fn scan_id_round_trips_through_the_session() {
        let server = NixMigrateServer::default();
        let stored = vec![item(Classification::Config, "/home/user/.config/app.toml")];
        let scan_id = server.store_scan(stored.clone()).expect("store scan");

        let resolved = server
            .resolve_items(&BackupParams {
                scan_id: Some(scan_id.clone()),
                items: None,
            })
            .expect("resolve by scan_id");
        assert_eq!(resolved.len(), 1);

        // A newer scan replaces the previous one.
        let newer_id = server
            .store_scan(vec![item(Classification::Data, "/home/user/data.txt")])
            .expect("store newer scan");
        assert_ne!(scan_id, newer_id);
        assert!(
            server
                .resolve_items(&BackupParams {
                    scan_id: Some(scan_id),
                    items: None,
                })
                .is_err(),
            "superseded scan ids must be rejected"
        );

        // Legacy explicit items still work, and scan_id wins when both given.
        let legacy = vec![item(Classification::Unknown, "/tmp/x")];
        let resolved = server
            .resolve_items(&BackupParams {
                scan_id: None,
                items: Some(legacy.clone()),
            })
            .expect("resolve legacy items");
        assert_eq!(resolved, legacy);
        let resolved = server
            .resolve_items(&BackupParams {
                scan_id: Some(newer_id),
                items: Some(vec![]),
            })
            .expect("scan_id wins over items");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].path, "/home/user/data.txt");

        assert!(
            server.resolve_items(&BackupParams::default()).is_err(),
            "neither scan_id nor items must be an error"
        );
    }

    #[test]
    fn secret_paths_redact_without_touching_other_items() {
        let mut items = vec![
            item(Classification::Secrets, "/home/user/.ssh/id_ed25519"),
            item(Classification::Config, "/home/user/.config/app.toml"),
        ];
        redact_secret_paths(&mut items);
        assert!(items[0].path.starts_with("[redacted-secret-"));
        assert!(items[0].relative_path.starts_with("[redacted-secret-"));
        assert_eq!(items[1].path, "/home/user/.config/app.toml");
    }

    #[test]
    fn allowed_roots_parse_and_match() {
        let roots = parse_allowed_roots(&std::ffi::OsString::from("/tmp:/home/user"));
        assert_eq!(roots.len(), 2);
        assert!(
            roots
                .iter()
                .any(|root| root.ends_with("tmp") || root == Path::new("/tmp"))
        );
    }
}
