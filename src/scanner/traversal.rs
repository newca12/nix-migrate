pub use crate::scanner::classify::{Classification, Confidence};
use crate::scanner::classify::{ClassificationResult, classify_path};
use crate::scanner::ignore::IgnoreList;
use crate::scanner::nix::resolve_and_check_nix;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScannedItem {
    /// Lossy string representation of the absolute path of the scanned entry.
    pub path: String,
    /// Whether the path and its relative form are valid UTF-8 strings.
    #[serde(default = "default_true")]
    pub path_is_utf8: bool,
    /// Path relative to the selected scan root.
    #[serde(default)]
    pub relative_path: String,
    /// Symlink target, canonicalized when it can be resolved.
    pub target: Option<String>,
    /// Heuristic category assigned to this entry.
    pub classification: Classification,
    /// Confidence in the classification.
    #[serde(default)]
    pub confidence: Confidence,
    /// Whether this entry is a collapsed subtree root (its contents were
    /// counted but are not listed individually).
    #[serde(default)]
    pub collapsed: bool,
    /// Number of filesystem entries this record represents, including the
    /// entry itself. Greater than 1 only for collapsed subtrees.
    #[serde(default)]
    pub entry_count: usize,
    /// Total size in bytes of the entries this record represents.
    #[serde(default)]
    pub subtree_size: u64,
    /// Whether this entry resolves to a directory.
    pub is_dir: bool,
    /// Whether this entry is a regular file (not a symlink or special file).
    #[serde(default = "default_true")]
    pub is_file: bool,
    /// Whether this entry is a symlink.
    #[serde(default)]
    pub is_symlink: bool,
    /// Entry metadata size in bytes (not recursive), or zero when unavailable.
    pub size: u64,
    /// Human-readable reason for the classification.
    pub description: Option<String>,
}

impl ScannedItem {
    /// Entries this record represents; legacy records without counts
    /// represent exactly one entry.
    pub fn effective_entry_count(&self) -> usize {
        if self.entry_count == 0 {
            1
        } else {
            self.entry_count
        }
    }

    /// Bytes this record represents; legacy records report their own size.
    pub fn effective_subtree_size(&self) -> u64 {
        if self.subtree_size == 0 {
            self.size
        } else {
            self.subtree_size
        }
    }

    /// Whether the recorded entry type is a directory, regular file, or
    /// symlink (as opposed to a socket, FIFO, device, or unknown type).
    pub fn has_supported_type(&self) -> bool {
        self.is_dir || self.is_file || self.is_symlink
    }
}

fn default_true() -> bool {
    true
}

/// Aggregate counts for a scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScanSummary {
    /// Number of scan records (collapsed subtrees count once).
    pub total_items: usize,
    /// Number of filesystem entries represented by all records.
    pub total_entries: usize,
    pub managed: usize,
    pub cache: usize,
    pub config: usize,
    pub data: usize,
    pub secrets: usize,
    pub unknown: usize,
    /// Records that are neither managed nor cache but cannot be backed up
    /// (special files or non-UTF-8 paths).
    pub special: usize,
    /// Summed bytes over all records, counting collapsed subtrees once by
    /// their aggregate size.
    pub total_bytes: u64,
}

pub fn summarize_items(items: &[ScannedItem]) -> ScanSummary {
    let mut summary = ScanSummary::default();
    for item in items {
        summary.total_items += 1;
        summary.total_entries = summary
            .total_entries
            .saturating_add(item.effective_entry_count());
        summary.total_bytes = summary
            .total_bytes
            .saturating_add(item.effective_subtree_size());
        match item.classification {
            Classification::Managed => summary.managed += 1,
            Classification::Cache => summary.cache += 1,
            Classification::Config => summary.config += 1,
            Classification::Data => summary.data += 1,
            Classification::Secrets => summary.secrets += 1,
            Classification::Unknown => summary.unknown += 1,
        }
        if item.classification != Classification::Managed
            && item.classification != Classification::Cache
            && !(item.path_is_utf8 && item.has_supported_type())
        {
            summary.special += 1;
        }
    }
    summary
}

/// Options controlling a scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Maximum traversal depth below the root (the root is depth 0).
    pub max_depth: Option<usize>,
    /// Stop after this many records have been emitted and mark the outcome
    /// as truncated.
    pub max_items: Option<usize>,
    /// Fail the whole scan on the first traversal error instead of
    /// collecting errors into the outcome and continuing.
    pub strict: bool,
    /// Collapse cache, version-control, and regenerable-environment
    /// subtrees into single aggregate records instead of listing every
    /// entry inside them.
    pub prune_subtrees: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            max_depth: None,
            max_items: None,
            strict: false,
            prune_subtrees: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanOutcome {
    /// Canonical scan root.
    pub root: PathBuf,
    /// Scan records, sorted by path.
    pub items: Vec<ScannedItem>,
    /// Traversal errors collected in non-strict mode.
    pub errors: Vec<String>,
    /// Whether scanning stopped early because `max_items` was reached.
    pub truncated: bool,
}

#[derive(Debug)]
pub enum ScanError {
    ResolvePath {
        path: PathBuf,
        source: std::io::Error,
    },
    NotDirectory(PathBuf),
    IgnoreLoad {
        path: PathBuf,
        source: std::io::Error,
    },
    Walk(walkdir::Error),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::ResolvePath { path, source } => {
                write!(f, "failed to resolve scan path {path:?}: {source}")
            }
            ScanError::NotDirectory(path) => write!(f, "scan path is not a directory: {path:?}"),
            ScanError::IgnoreLoad { path, source } => {
                write!(f, "failed to load ignore file {path:?}: {source}")
            }
            ScanError::Walk(error) => write!(f, "failed to scan directory: {error}"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ScanError::ResolvePath { source, .. } => Some(source),
            ScanError::NotDirectory(_) => None,
            ScanError::IgnoreLoad { source, .. } => Some(source),
            ScanError::Walk(error) => Some(error),
        }
    }
}

/// Canonicalizes the requested root, loads the ignore file, and scans.
///
/// This is the shared entry point used by both the CLI and the MCP server.
/// `ignore_file`, when given, replaces the default
/// `<root>/.nix-migrate-ignore` location.
pub fn scan_directory(
    requested: &Path,
    ignore_file: Option<&Path>,
    options: &ScanOptions,
) -> Result<ScanOutcome, ScanError> {
    let root = std::fs::canonicalize(requested).map_err(|source| ScanError::ResolvePath {
        path: requested.to_path_buf(),
        source,
    })?;
    if !root.is_dir() {
        return Err(ScanError::NotDirectory(root));
    }
    let ignore_path = ignore_file
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join(".nix-migrate-ignore"));
    let ignore_list =
        IgnoreList::load_from_file(&ignore_path).map_err(|source| ScanError::IgnoreLoad {
            path: ignore_path.clone(),
            source,
        })?;
    Scanner::with_options(root, ignore_list, options.clone())
        .scan()
        .map_err(ScanError::Walk)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrunedKind {
    Cache,
    RegenerableEnvironment,
    VersionControl,
}

#[derive(Debug)]
struct PrunedSubtree {
    classification: Classification,
    reason: String,
    confidence: Confidence,
    entry_count: usize,
    subtree_size: u64,
}

pub struct Scanner {
    root: PathBuf,
    ignore_list: IgnoreList,
    options: ScanOptions,
}

impl Scanner {
    pub fn new(root: PathBuf, ignore_list: IgnoreList) -> Self {
        Scanner::with_options(root, ignore_list, ScanOptions::default())
    }

    pub fn with_options(root: PathBuf, ignore_list: IgnoreList, options: ScanOptions) -> Self {
        Scanner {
            root,
            ignore_list,
            options,
        }
    }

    pub fn scan(&self) -> Result<ScanOutcome, walkdir::Error> {
        let mut items = Vec::new();
        let mut errors = Vec::new();
        let mut truncated = false;

        let mut builder = WalkDir::new(&self.root).follow_links(false);
        if let Some(max_depth) = self.options.max_depth {
            builder = builder.max_depth(max_depth);
        }
        let mut it = builder.into_iter();

        'outer: loop {
            let entry = match it.next() {
                None => break,
                Some(Err(error)) => {
                    if self.options.strict {
                        return Err(error);
                    }
                    errors.push(error.to_string());
                    continue;
                }
                Some(Ok(entry)) => entry,
            };

            let path = entry.path();

            // 1. Check if the path is ignored via .nix-migrate-ignore
            if self.ignore_list.is_ignored(path, &self.root) {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }

            // 2. Resolve symlink and check if it is managed by Nix
            let is_symlink = entry.file_type().is_symlink();
            let is_file = entry.file_type().is_file();
            let (is_nix, resolved_target) = resolve_and_check_nix(path);
            let target = is_symlink.then_some(resolved_target).flatten();

            let metadata = entry.metadata().ok();
            let is_dir =
                entry.file_type().is_dir() || (entry.file_type().is_symlink() && path.is_dir());
            let size = metadata.map(|m| m.len()).unwrap_or(0);
            let relative_path = path
                .strip_prefix(&self.root)
                .unwrap_or(path)
                .to_string_lossy()
                .to_string();
            let path_is_utf8 = path.to_str().is_some()
                && path
                    .strip_prefix(&self.root)
                    .unwrap_or(path)
                    .to_str()
                    .is_some();

            let make_item = |classification: Classification,
                             description: String,
                             confidence: Confidence,
                             collapsed: bool,
                             entry_count: usize,
                             subtree_size: u64| {
                ScannedItem {
                    path: path.to_string_lossy().to_string(),
                    path_is_utf8,
                    relative_path: relative_path.clone(),
                    target: target.as_ref().map(|t| t.to_string_lossy().to_string()),
                    classification,
                    confidence,
                    collapsed,
                    entry_count,
                    subtree_size,
                    is_dir,
                    is_file,
                    is_symlink,
                    size,
                    description: Some(description),
                }
            };

            if is_nix {
                items.push(make_item(
                    Classification::Managed,
                    "Managed by Nix (/nix/store)".to_string(),
                    Confidence::High,
                    false,
                    1,
                    size,
                ));

                // Early pruning rule: If directory itself is symlinked to /nix/store, do NOT walk its children.
                if is_dir {
                    it.skip_current_dir();
                }
                if self.reached_limit(items.len()) {
                    truncated = true;
                    break 'outer;
                }
                continue;
            }

            // Skip the root scan directory itself from the output items to keep report clean,
            // but we must traverse it.
            if path == self.root {
                continue;
            }

            // 3. Classify the non-managed path
            let classified = classify_path(
                &self.root,
                path,
                self.ignore_list.classification_override(path, &self.root),
            );

            // 4. Collapse prunable subtrees (except the root itself) into a
            // single aggregate record so huge cache/VCS/build trees do not
            // flood the report.
            if self.options.prune_subtrees
                && entry.file_type().is_dir()
                && !is_symlink
                && let Some(pruned) = self.pruned_subtree(path, &classified, &mut errors)?
            {
                items.push(make_item(
                    pruned.classification,
                    pruned.reason,
                    pruned.confidence,
                    true,
                    pruned.entry_count,
                    pruned.subtree_size,
                ));
                it.skip_current_dir();
                if self.reached_limit(items.len()) {
                    truncated = true;
                    break 'outer;
                }
                continue;
            }

            items.push(make_item(
                classified.classification,
                classified.reason,
                classified.confidence,
                false,
                1,
                size,
            ));
            if self.reached_limit(items.len()) {
                truncated = true;
                break 'outer;
            }
        }

        items.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ScanOutcome {
            root: self.root.clone(),
            items,
            errors,
            truncated,
        })
    }

    fn reached_limit(&self, count: usize) -> bool {
        self.options.max_items.is_some_and(|limit| count >= limit)
    }

    /// If `path` is the root of a subtree that should be collapsed, walks it
    /// to count entries and bytes and returns the aggregate record data.
    fn pruned_subtree(
        &self,
        path: &Path,
        classified: &ClassificationResult,
        errors: &mut Vec<String>,
    ) -> Result<Option<PrunedSubtree>, walkdir::Error> {
        let file_name = path
            .file_name()
            .map(|f| f.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let (kind, classification) = if matches!(file_name.as_str(), ".git" | ".hg" | ".svn") {
            (PrunedKind::VersionControl, classified.classification)
        } else if matches!(file_name.as_str(), ".venv" | "venv" | ".tox") {
            (PrunedKind::RegenerableEnvironment, Classification::Cache)
        } else if classified.classification == Classification::Cache {
            (PrunedKind::Cache, Classification::Cache)
        } else {
            return Ok(None);
        };

        let (entry_count, subtree_size) = self.aggregate_subtree(path, errors)?;
        let (label, confidence) = match kind {
            PrunedKind::Cache => ("cache", Confidence::High),
            PrunedKind::RegenerableEnvironment => ("regenerable environment", Confidence::High),
            PrunedKind::VersionControl => ("version-control", Confidence::Medium),
        };
        let reason = if kind == PrunedKind::VersionControl {
            format!(
                "Collapsed {label} subtree ({entry_count} entries, {subtree_size} bytes); \
                 contents are not listed or copied file-by-file — preserve history \
                 separately (push or clone) and back up the working tree."
            )
        } else {
            format!(
                "Collapsed {label} subtree ({entry_count} entries, {subtree_size} bytes); \
                 contents are not listed individually."
            )
        };

        Ok(Some(PrunedSubtree {
            classification,
            reason,
            confidence,
            entry_count,
            subtree_size,
        }))
    }

    fn aggregate_subtree(
        &self,
        path: &Path,
        errors: &mut Vec<String>,
    ) -> Result<(usize, u64), walkdir::Error> {
        let mut entry_count = 0usize;
        let mut subtree_size = 0u64;
        for entry in WalkDir::new(path).follow_links(false) {
            match entry {
                Ok(entry) => {
                    entry_count = entry_count.saturating_add(1);
                    if let Ok(metadata) = entry.metadata() {
                        subtree_size = subtree_size.saturating_add(metadata.len());
                    }
                }
                Err(error) => {
                    if self.options.strict {
                        return Err(error);
                    }
                    errors.push(error.to_string());
                }
            }
        }
        Ok((entry_count.max(1), subtree_size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use tempfile::tempdir;

    fn scan(root: &Path) -> ScanOutcome {
        Scanner::new(root.to_path_buf(), IgnoreList::default())
            .scan()
            .expect("temporary tree should be readable")
    }

    fn classification_for(items: &[ScannedItem], relative: &str) -> Classification {
        items
            .iter()
            .find(|item| item.relative_path == relative)
            .unwrap_or_else(|| panic!("expected an item for {relative}"))
            .classification
    }

    #[test]
    fn test_scanner_traversal() -> std::io::Result<()> {
        let dir = tempdir()?;
        let root = dir.path();

        // Create some files
        let cache_dir = root.join(".cache");
        std::fs::create_dir(&cache_dir)?;
        File::create(cache_dir.join("some_cache_file"))?;

        let config_dir = root.join(".config");
        std::fs::create_dir(&config_dir)?;
        let my_conf = config_dir.join("app.toml");
        File::create(&my_conf)?;

        let secrets_file = root.join("id_rsa");
        File::create(&secrets_file)?;

        let results = scan(root);

        // Verify we found and classified the files correctly. The cache tree
        // is collapsed into a single aggregate record.
        let app_toml_item = results
            .items
            .iter()
            .find(|i| i.path.ends_with("app.toml"))
            .unwrap();
        assert_eq!(app_toml_item.classification, Classification::Config);

        let secrets_item = results
            .items
            .iter()
            .find(|i| i.path.ends_with("id_rsa"))
            .unwrap();
        assert_eq!(secrets_item.classification, Classification::Secrets);

        let cache_item = results
            .items
            .iter()
            .find(|i| i.relative_path == ".cache")
            .unwrap();
        assert_eq!(cache_item.classification, Classification::Cache);
        assert!(cache_item.collapsed);
        assert_eq!(cache_item.entry_count, 2);
        assert!(
            !results
                .items
                .iter()
                .any(|i| i.relative_path.contains("some_cache_file")),
            "collapsed cache contents must not be listed individually"
        );

        Ok(())
    }

    #[test]
    fn test_classifies_nested_caches_and_secret_paths() -> std::io::Result<()> {
        let dir = tempdir()?;
        let root = dir.path();

        for path in [
            ".cargo/registry/index",
            "target/debug/deps/build-file",
            ".ssh/known_hosts",
        ] {
            let file_path = root.join(path);
            std::fs::create_dir_all(file_path.parent().expect("file has a parent"))?;
            File::create(file_path)?;
        }
        File::create(root.join(".env.local"))?;

        let results = scan(root);

        // The cache/build trees collapse at their roots.
        assert_eq!(
            classification_for(&results.items, ".cargo/registry"),
            Classification::Cache
        );
        assert!(
            !results
                .items
                .iter()
                .any(|i| i.relative_path.contains("index"))
        );
        let target_item = results
            .items
            .iter()
            .find(|i| i.relative_path == "target")
            .expect("target subtree should be collapsed");
        assert!(target_item.collapsed);
        assert_eq!(target_item.entry_count, 4);
        assert!(
            !results
                .items
                .iter()
                .any(|i| i.relative_path.contains("build-file"))
        );

        assert_eq!(
            classification_for(&results.items, ".ssh/known_hosts"),
            Classification::Secrets
        );
        assert_eq!(
            classification_for(&results.items, ".env.local"),
            Classification::Secrets
        );

        Ok(())
    }

    #[test]
    fn git_subtrees_collapse_without_losing_the_working_tree() -> std::io::Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        let git_object = root.join("repo/.git/objects/ab/cdef1234");
        std::fs::create_dir_all(git_object.parent().expect("file has a parent"))?;
        File::create(&git_object)?;
        File::create(root.join("repo/main.rs"))?;

        let results = scan(root);

        let git_item = results
            .items
            .iter()
            .find(|i| i.relative_path == "repo/.git")
            .expect(".git subtree should be collapsed");
        assert!(git_item.collapsed);
        assert_eq!(git_item.classification, Classification::Unknown);
        assert_eq!(git_item.entry_count, 4);
        assert!(
            !results
                .items
                .iter()
                .any(|i| i.relative_path.contains("objects")),
            ".git internals must not be listed individually"
        );
        assert_eq!(
            classification_for(&results.items, "repo/main.rs"),
            Classification::Unknown
        );
        Ok(())
    }

    #[test]
    fn items_are_sorted_and_max_items_truncates() -> std::io::Result<()> {
        let dir = tempdir()?;
        let root = dir.path();
        for name in ["zebra.txt", "alpha.txt", "middle.txt"] {
            File::create(root.join(name))?;
        }

        let options = ScanOptions {
            max_items: Some(2),
            ..ScanOptions::default()
        };
        let outcome = Scanner::with_options(root.to_path_buf(), IgnoreList::default(), options)
            .scan()
            .expect("scan should succeed");
        assert!(outcome.truncated);
        assert_eq!(outcome.items.len(), 2);
        assert!(
            outcome
                .items
                .windows(2)
                .all(|pair| pair[0].path <= pair[1].path)
        );

        let outcome = scan(root);
        assert!(!outcome.truncated);
        assert_eq!(outcome.items.len(), 3);
        Ok(())
    }

    #[test]
    fn classification_override_from_ignore_file_applies() -> std::io::Result<()> {
        use std::io::Write as _;

        let dir = tempdir()?;
        let root = dir.path();
        File::create(root.join("app.toml"))?;
        let ignore_file = root.join(".nix-migrate-ignore");
        let mut file = File::create(&ignore_file)?;
        writeln!(file, "classify Secrets app.toml")?;
        drop(file);

        let ignore_list = IgnoreList::load_from_file(&ignore_file)?;
        let outcome = Scanner::new(root.to_path_buf(), ignore_list)
            .scan()
            .expect("scan should succeed");
        let item = outcome
            .items
            .iter()
            .find(|i| i.relative_path == "app.toml")
            .expect("app.toml should be scanned");
        assert_eq!(item.classification, Classification::Secrets);
        assert_eq!(item.confidence, Confidence::High);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn non_strict_scan_collects_errors_and_strict_scan_fails() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir()?;
        let root = dir.path();
        let closed_dir = root.join("closed");
        std::fs::create_dir(&closed_dir)?;
        File::create(closed_dir.join("hidden.txt"))?;
        File::create(root.join("visible.txt"))?;
        std::fs::set_permissions(&closed_dir, std::fs::Permissions::from_mode(0o000))?;

        let outcome = Scanner::new(root.to_path_buf(), IgnoreList::default())
            .scan()
            .expect("non-strict scan should complete with collected errors");
        // Restore access before asserting (and before tempdir cleanup).
        std::fs::set_permissions(&closed_dir, std::fs::Permissions::from_mode(0o755))?;

        assert!(
            outcome
                .items
                .iter()
                .any(|i| i.relative_path == "visible.txt"),
            "readable entries should still be reported"
        );
        assert!(
            !outcome.errors.is_empty(),
            "the unreadable directory should be reported as a scan error"
        );

        std::fs::set_permissions(&closed_dir, std::fs::Permissions::from_mode(0o000))?;
        let strict_result = Scanner::with_options(
            root.to_path_buf(),
            IgnoreList::default(),
            ScanOptions {
                strict: true,
                ..ScanOptions::default()
            },
        )
        .scan();
        std::fs::set_permissions(&closed_dir, std::fs::Permissions::from_mode(0o755))?;
        assert!(strict_result.is_err(), "strict scan should fail on errors");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_marks_non_utf8_paths_as_unrepresentable() -> std::io::Result<()> {
        use std::os::unix::ffi::OsStringExt;

        let dir = tempdir()?;
        let file_name = std::ffi::OsString::from_vec(b"invalid-\xff-name".to_vec());
        File::create(dir.path().join(file_name))?;

        let results = scan(dir.path());
        let item = results
            .items
            .iter()
            .find(|item| !item.path_is_utf8)
            .expect("non-UTF-8 path should still be reported");

        assert!(item.path.contains('\u{fffd}'));
        assert!(item.relative_path.contains('\u{fffd}'));

        Ok(())
    }
}
