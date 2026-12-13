# Architecture and security model

## Components

- `src/lib.rs` is the shared library core; `src/cli.rs` provides the
  `scan`/`script`/`checklist`/`serve` subcommands on top of it. With no
  arguments the binary runs the MCP server, keeping existing MCP client
  configurations working unchanged.
- `src/scanner/` traverses a selected directory, applies ignore rules,
  resolves symlinks, collapses large subtrees, and classifies entries.
- `src/mcp/` exposes the scanner and output generators as tools over a local
  stdio MCP connection, keeping the most recent scan in memory under a
  `scan_id` so clients never echo item lists back.
- `src/output/` generates a Bash backup script and a Markdown restore
  checklist. Neither output is executed by the server.

There is no network listener or embedded model client. The MCP client is
responsible for any research or reasoning about unknown files.

## Scan behavior

The requested root is canonicalized once before scanning. `walkdir` does not
follow directory symlinks. Symlink targets are canonicalized when possible;
only symlinks are canonicalized per-entry (the root and real parent
directories are already resolved, and symlinked directories are never
descended into). Targets under `/nix/store` are classified as managed. A
dangling absolute symlink into `/nix/store` is also treated as managed,
while a substring in an unrelated path is not.

Managed detection deliberately uses the *actual symlink target* rather than
home-manager's generation metadata (the `home-files` tree / putter manifest
inside the current generation). Home-manager activation links every managed
target into `$HOME`, so a live symlink into the store is the ground truth
for the file as it exists now. Matching manifest paths instead would
misclassify files the user has since replaced with real files — exactly the
imperative drift a migration audit must surface.

Cache, version-control (`.git`/`.hg`/`.svn`), and
regenerable-environment (`.venv`/`venv`/`.tox`) subtrees are collapsed: the
subtree root is emitted as a single record whose `entry_count`/`subtree_size`
aggregate the subtree (walked for metadata only, never listed entry by
entry), and parent traversal does not descend into it. Scans can be bounded
with `max_items` (marks the outcome `truncated`) and `max_depth`. Records
are sorted by path, so output is deterministic for a given tree.

The scanner reports paths and metadata, not scanned file contents. It reads
the configured ignore file. Paths are returned as strings; entries whose
paths are not valid UTF-8 are marked and are not copied by generated
outputs. Ignore patterns are literal path/component matches, not glob
expressions.

Traversal errors are collected into the outcome's `errors` list and
scanning continues in the default non-strict mode; strict mode fails the
scan on the first error instead. A non-strict scan with errors is therefore
explicitly partial — consumers must check `errors` rather than assume
completeness.

Classification is heuristic, ordered from curated application paths and
sensitive/cache-specific cases to broader configuration and data cases, and
carries a confidence (`High`/`Medium`/`Low`). It can produce false positives
and negatives; users should review the result. `classify <Classification>
<pattern>` directives in the ignore file override heuristics per path
(first match wins), but never override Nix-managed detection.

## Generated outputs

The backup script excludes `Managed` and `Cache` entries and collapsed
cache/environment subtrees. It creates directory entries — including
collapsed version-control subtrees — without recursively copying their
contents, so an excluded child is not reintroduced by copying a parent and
collapsed contents are never copied file-by-file. It copies regular files
without `-R`, preserves symlinks (including symlinks to directories) as
links, and skips special entries and non-UTF-8 paths while naming each
skipped entry on stderr. It keeps paths relative to the selected scan root,
quotes shell arguments, uses `umask 077`, creates the destination
atomically (parent directories, then an exclusive `mkdir`) and refuses an
existing destination, and stops on copy errors or an unexpected source
type. Every copied item is appended to
`$DEST_DIR/.nix-migrate-manifest.tsv` (`category`, relative path, source
path), so the backup carries a manifest of exactly what it contains —
note a run that aborts partway leaves a partial destination plus the
manifest prefix for the items completed before the failure.

The backup produced by running the script may contain private keys,
credentials, personal documents, or other sensitive data. The script is
generated as text and is never executed by the server. Review it before
running and encrypt the resulting backup before transferring or storing it
elsewhere. The restore checklist treats file names and descriptions as
untrusted text, shows each item's backup location alongside its original
path (plus symlink target, size, confidence, and collapsed-subtree notes),
and names skipped special/non-UTF-8 entries for manual handling instead of
presenting them as restorable.

## Trust boundary

The server runs with the operating-system permissions of its user. An MCP
client can request a scan of any directory that user can access — unless
`NIX_MIGRATE_ALLOWED_ROOTS` is set, in which case scan roots must lie under
one of the configured canonical roots — and receives the returned paths,
metadata, and symlink targets. `redact_secrets: true` replaces Secrets
paths in scan responses with placeholders for clients that should not see
them during exploration; the stored scan retains real paths, so scripts
generated afterwards (`scan_id`) contain them again. Run the server only
with clients you trust and only scan directories whose names and structure
you are willing to disclose to that client.

Only the most recent scan is retained, in memory, for the process lifetime;
a new `scan_home` replaces it and superseded `scan_id`s are rejected. The
backup/checklist generators resolve items from that session when given a
`scan_id`. For compatibility they also accept a legacy explicit `items`
list, which is treated as fully untrusted caller input: paths are
validated and quoted, invalid path shapes refuse generation, and the
script re-checks entry types at run time. Generated scripts should still
be reviewed as user-controlled output before execution. The CLI applies no
allowed-roots policy: the invoker is the local user naming an explicit
path at a terminal.
