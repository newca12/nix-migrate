# nix-migrate

`nix-migrate` is a Nix-aware filesystem scanner with both a command-line interface and a local Model Context Protocol (MCP) server. It helps you find files that may need manual migration before a reinstall, then generates a backup script and a restore checklist for you to review.

The scanner is deterministic and does not use an embedded LLM. Any reasoning happens in the MCP client — or in your own judgement when using the CLI.

## Features

- Scans a directory tree without following directory symlinks, returning records sorted by path.
- Resolves symlink targets to identify paths under `/nix/store` as `Managed` (only symlinks are canonicalized; the scan root is canonicalized once).
- Applies `.nix-migrate-ignore` patterns before classification, prunes ignored subtrees, and supports per-path classification overrides.
- Collapses cache, version-control (`.git`/`.hg`/`.svn`), and regenerable-environment(`.venv`/`venv`/`.tox`) subtrees into single aggregate records with entry counts and total sizes, so scanning a real home directory stays bounded — contents of collapsed subtrees are counted, not listed.
- Classifies results as `Managed`, `Config`, `Data`, `Cache`, `Secrets`, or `Unknown`, each with a heuristic confidence (`High`/`Medium`/`Low`).
- Bounds scans with `max_items`/`max_depth`; in non-strict mode traversal errors are reported in an `errors` list instead of aborting the scan (strict mode restores fail-fast behaviour).
- Exposes the same core through a CLI (`scan`/`script`/`checklist`/`serve`) and over stdio MCP (`scan_home`, `generate_backup_script`, `generate_restore_checklist`).
- MCP generation works by `scan_id`: `scan_home` stores the latest scan in memory (nothing is written to disk) and returns an ID plus a summary, so the client never has to echo the item list back. Passing explicit `items` remains as a deprecated fallback.
- Generates scripts that preserve relative paths, avoid shell interpolation of file names, use a private umask, skip special filesystem entries, stop on copy errors, create the destination atomically, and record everything copied in a `.nix-migrate-manifest.tsv` inside the backup.
- Restore checklists show both the original path and its location inside the backup (`<category>/<relative path>`), plus symlink targets, sizes, collapsed-subtree notes, and a named list of skipped entries needing manual handling.

Classification is heuristic: review results before relying on them for a migration.

| Classification | Meaning |
| --- | --- |
| `Managed` | Resolves into `/nix/store`; excluded from backups. |
| `Config` | Likely application or shell configuration. |
| `Data` | Likely user files or local application state. |
| `Cache` | Likely temporary or regenerable data; excluded from backups. |
| `Secrets` | Likely credentials, tokens, or key material. |
| `Unknown` | Needs manual review. |

## Safety and privacy

- The scanner reads directory entries and metadata; it does not read the contents of scanned files. It does read the selected ignore file.
- Scan results include file paths and symlink targets. Only scan directories whose names and structure you are comfortable sharing with your MCP client. For exploration, `scan_home` accepts `redact_secrets: true` to replace Secrets paths with placeholders (the stored scan keeps real paths so later script generation still works — note the generated script/checklist returned by those tools will contain the real paths again).
- The MCP server runs as a local stdio process, with the permissions of the user who starts it. A client can request a scan of any directory that user can access, unless the server is started with `NIX_MIGRATE_ALLOWED_ROOTS` set to a colon-separated list of allowed root directories. Run it only with clients you trust.
- Only the most recent MCP scan is retained, in memory only, for the lifetime of the server process. A new scan replaces it.
- The generated backup script is not executed by the server. Review it before running. It excludes `Managed` and `Cache` entries, does not recursively copy directory entries, and preserves symlinks rather than following them. Collapsed subtrees appear only as (empty) directories in the backup — their contents are deliberately not copied file-by-file; preserve e.g. repository history separately.
- The script creates a new destination with `umask 077` and refuses to overwrite an existing destination. Choose a destination that does not already exist. Backups can still contain private keys, tokens, or personal data: encrypt them before transferring or storing them elsewhere. Back up databases and browser profiles with the owning application closed.
- Unless strict mode is on, a scan may be partial: check the `errors` list (non-empty means some entries could not be read and are missing from the results).

## Command line

```bash
# Human-readable scan report
nix-migrate scan ~/Photos

# Machine-readable JSON report, bounded
nix-migrate scan --json --max-items 500 ~

# Generate a backup script / restore checklist straight from a scan
nix-migrate script ~ > backup.sh && less backup.sh
nix-migrate checklist ~ > RESTORE-CHECKLIST.md

# Run the MCP server (also the default with no arguments)
nix-migrate
nix-migrate serve
```

Exit codes: `0` success, `1` runtime error, `2` usage error. Scan errors collected in non-strict mode are printed to standard error. `--redact-secrets`, `--json`, `--limit`, and `--offset` are valid for `scan` only. With no subcommand the binary runs the MCP server, so existing MCP client configurations keep working unchanged.

Example (abridged):

```console
$ nix-migrate scan ~
Root: /home/user
Records: 4213 (208731 entries, 96141598720 bytes)
Managed: 812  Cache: 96  Config: 310  Data: 1402  Secrets: 27  Unknown: 1566  Special: 3
Config   /home/user/.config/app/settings.toml   2048 bytes
Secrets  /home/user/.ssh/id_ed25519             399 bytes
```

## MCP tools

### `scan_home`

Scans a directory and returns its classified items for one page, plus a summary of the whole scan.

| Parameter | Required | Description |
| --- | --- | --- |
| `path` | No | Directory to scan; defaults to the server user's home directory (`$HOME`). |
| `ignore_file` | No | Path to a custom `.nix-migrate-ignore` file. By default, the scanner looks for that file in the scan root. |
| `max_items` | No | Stop after this many records and mark the result `truncated`. |
| `max_depth` | No | Maximum traversal depth below the root (minimum 1). |
| `strict` | No | Fail on the first traversal error instead of collecting `errors`. |
| `redact_secrets` | No | Replace Secrets paths in the returned items with placeholders. |
| `offset` / `limit` | No | Paginate the returned `items`; `total_items` always reports the full record count. |

The response includes `scan_id`, the canonical `root`, `summary` counts, `errors`, `truncated`, and `items`. Each item includes its absolute path, path relative to the scan root, classification, confidence, whether it is a collapsed subtree (`collapsed`, `entry_count`, `subtree_size`), size, file-type flags, a UTF-8 path indicator (`path_is_utf8`), and a symlink target when applicable. Non-UTF-8 paths are represented lossily for reporting and are not copied by generated scripts.

### `generate_backup_script`

Returns a Bash script (plain text) backing up `Config`, `Data`, `Secrets`, and `Unknown` items. It does not back up `Managed` or `Cache` items. Pass `scan_id` from `scan_home` (preferred); the deprecated `items` parameter accepts a previously returned item list instead. When both are given, `scan_id` wins.

### `generate_restore_checklist`

Accepts the same parameters and returns a Markdown checklist (plain text). Each entry shows the original path, its backup location, and relevant details such as symlink target, size, and collapsed-subtree notes. File names are rendered as code so unusual names cannot introduce extra checklist content. Skipped special/non-UTF-8 entries are listed by name for manual handling.

## Ignore file

Create `.nix-migrate-ignore` in the scan root to skip entries. Blank lines and lines beginning with `#` are ignored. A plain name matches that path component anywhere in the tree; a leading `/` makes a pattern relative to the scan root. Wildcards are not supported.

```text
# Match these components anywhere
node_modules
.cache
__pycache__

# Match only these paths from the scan root
/Downloads
/Videos
```

A `classify` directive overrides the heuristic classification for matching paths (first match wins; Nix-managed detection still takes precedence):

```text
classify Secrets gh-token
classify Data /notes
```

## Run and develop

The Nix flake provides the application package and a development shell. From the repository root:

```bash
# Start the stdio MCP server
nix run .

# Or use the CLI after building
nix build
./result/bin/nix-migrate scan --json ~ | less

# Enter the development environment
nix develop

# Validate changes
nix develop -c cargo fmt --check
nix develop -c cargo check --locked
nix develop -c cargo clippy --locked --all-targets -- -D warnings
nix develop -c cargo test --locked

# Build the Nix package
nix build
```

Building from source with Cargo requires Rust >= 1.88 (`rust-version` in `Cargo.toml`); the Nix flake always builds with the latest stable Rust.

The server waits for MCP JSON-RPC messages on standard input and writes responses to standard output; it is not an interactive command-line scanner (use the CLI subcommands for that).

## OpenCode and other MCP clients

Register `nix-migrate` as a **local stdio MCP server** in your client. The command to launch the flake from another working directory is:

```text
nix run /absolute/path/to/nix-migrate
```

Replace the example path with the repository's absolute path. MCP configuration formats vary by client and version; use the current configuration reference for your client rather than copying an outdated config schema.

## Project layout

- `src/lib.rs` / `src/cli.rs` — library core shared by the CLI and the MCP server; CLI argument handling.
- `src/scanner/` — ignore parsing (including `classify` overrides), symlink/Nix-store checks, traversal with subtree collapsing, and classification rules.
- `src/mcp/` — stdio MCP server, scan sessions, and tool definitions.
- `src/output/` — backup-script and restore-checklist generation.
- `ARCHITECTURE.md` — implementation and trust-boundary notes.

## License

MIT; see [LICENSE](LICENSE).
