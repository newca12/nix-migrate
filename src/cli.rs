//! Command-line interface sharing the scanner/output core with the MCP
//! server. With no arguments the binary runs the stdio MCP server, which
//! keeps existing MCP client configurations working unchanged.

use crate::mcp::server::{redact_secret_paths, run_server};
use crate::output::checklist::generate_restore_checklist;
use crate::output::script::generate_backup_script;
use crate::scanner::traversal::{
    ScanOptions, ScanOutcome, ScanSummary, ScannedItem, scan_directory, summarize_items,
};
use serde::Serialize;
use std::fmt;
use std::path::PathBuf;

pub const USAGE: &str = "\
Usage: nix-migrate [COMMAND] [OPTIONS] <PATH>

Commands:
  (none)       Run the stdio MCP server (default; used by MCP clients)
  serve        Run the stdio MCP server
  scan         Scan a directory and print a report (add --json for JSON)
  script       Scan a directory and print a generated backup script
  checklist    Scan a directory and print a restore checklist

Options (scan/script/checklist):
  --ignore-file <PATH>  Ignore file (default: <PATH>/.nix-migrate-ignore)
  --max-items <N>       Stop after N scan records (result is truncated)
  --max-depth <N>       Maximum traversal depth below PATH (minimum 1)
  --strict              Fail on the first traversal error instead of
                        reporting partial results with errors
  --redact-secrets      Replace Secrets paths with placeholders (scan only)
  --json                Print machine-readable JSON (scan only)
  --offset <N>          Skip the first N records in the report (scan only)
  --limit <N>           Print at most N records (scan only)
  -h, --help            Show this help
  -V, --version         Show version
";

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Runtime(String),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Runtime(_) => 1,
        }
    }

    fn usage(message: &str) -> Self {
        CliError::Usage(format!("{message}\n\n{USAGE}"))
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(message) | CliError::Runtime(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for CliError {}

#[derive(Debug, Default, PartialEq)]
struct ScanArgs {
    path: Option<PathBuf>,
    ignore_file: Option<PathBuf>,
    max_items: Option<usize>,
    max_depth: Option<usize>,
    limit: Option<usize>,
    offset: Option<usize>,
    strict: bool,
    redact_secrets: bool,
    json: bool,
}

#[derive(Debug, PartialEq)]
enum Command {
    Serve,
    Help,
    Version,
    Scan(ScanArgs),
    Script(ScanArgs),
    Checklist(ScanArgs),
}

fn parse_number(tokens: &[String], index: &mut usize, option: &str) -> Result<usize, CliError> {
    *index += 1;
    let value = tokens
        .get(*index)
        .ok_or_else(|| CliError::usage(&format!("{option} requires a value")))?;
    value.parse::<usize>().map_err(|_| {
        CliError::usage(&format!(
            "{option} expects a non-negative integer, got '{value}'"
        ))
    })
}

fn parse_scan_args(tokens: &[String], command: &str) -> Result<Command, CliError> {
    let mut args = ScanArgs::default();
    let mut index = 0;
    while index < tokens.len() {
        match tokens[index].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--strict" => args.strict = true,
            "--redact-secrets" => args.redact_secrets = true,
            "--json" => args.json = true,
            "--ignore-file" => {
                index += 1;
                let value = tokens
                    .get(index)
                    .ok_or_else(|| CliError::usage("--ignore-file requires a value"))?;
                args.ignore_file = Some(PathBuf::from(value));
            }
            "--max-items" => {
                args.max_items = Some(parse_number(tokens, &mut index, "--max-items")?)
            }
            "--max-depth" => {
                args.max_depth = Some(parse_number(tokens, &mut index, "--max-depth")?)
            }
            "--limit" => args.limit = Some(parse_number(tokens, &mut index, "--limit")?),
            "--offset" => args.offset = Some(parse_number(tokens, &mut index, "--offset")?),
            option if option.starts_with('-') => {
                return Err(CliError::usage(&format!("unknown option '{option}'")));
            }
            positional => {
                if args.path.is_some() {
                    return Err(CliError::usage("exactly one directory PATH is allowed"));
                }
                args.path = Some(PathBuf::from(positional));
            }
        }
        index += 1;
    }

    if args.max_depth == Some(0) {
        return Err(CliError::usage("--max-depth must be at least 1"));
    }
    if command != "scan" && (args.json || args.limit.is_some() || args.offset.is_some()) {
        return Err(CliError::usage(
            "--json, --limit, and --offset are only valid for the scan command",
        ));
    }

    Ok(match command {
        "scan" => Command::Scan(args),
        "script" => Command::Script(args),
        _ => Command::Checklist(args),
    })
}

fn parse_args(args: &[String]) -> Result<Command, CliError> {
    match args.first().map(String::as_str) {
        None => Ok(Command::Serve),
        Some("serve") => {
            if args.len() == 1 {
                Ok(Command::Serve)
            } else {
                Err(CliError::usage("the serve command takes no arguments"))
            }
        }
        Some("-h" | "--help" | "help") => Ok(Command::Help),
        Some("-V" | "--version") => Ok(Command::Version),
        Some(command @ ("scan" | "script" | "checklist")) => parse_scan_args(&args[1..], command),
        Some(other) => Err(CliError::usage(&format!("unknown command '{other}'"))),
    }
}

fn execute_scan(args: &ScanArgs) -> Result<ScanOutcome, CliError> {
    let path = args
        .path
        .as_ref()
        .ok_or_else(|| CliError::usage("missing directory PATH"))?;
    let options = ScanOptions {
        max_depth: args.max_depth,
        max_items: args.max_items,
        strict: args.strict,
        prune_subtrees: true,
    };
    let outcome = scan_directory(path, args.ignore_file.as_deref(), &options)
        .map_err(|error| CliError::Runtime(error.to_string()))?;
    for error in &outcome.errors {
        eprintln!("nix-migrate: scan error: {error}");
    }
    if outcome.truncated {
        eprintln!(
            "nix-migrate: scan truncated after {} records (max_items reached)",
            outcome.items.len()
        );
    }
    Ok(outcome)
}

#[derive(Serialize)]
struct CliScanReport {
    root: String,
    total_items: usize,
    returned_items: usize,
    summary: ScanSummary,
    errors: Vec<String>,
    truncated: bool,
    items: Vec<ScannedItem>,
}

fn page_items(args: &ScanArgs, items: &[ScannedItem]) -> Vec<ScannedItem> {
    let offset = args.offset.unwrap_or(0).min(items.len());
    let end = match args.limit {
        Some(limit) => offset.saturating_add(limit).min(items.len()),
        None => items.len(),
    };
    items[offset..end].to_vec()
}

fn print_scan(args: &ScanArgs, outcome: &ScanOutcome) -> Result<(), CliError> {
    let summary = summarize_items(&outcome.items);
    let mut page = page_items(args, &outcome.items);
    if args.redact_secrets {
        redact_secret_paths(&mut page);
    }

    if args.json {
        let report = CliScanReport {
            root: outcome.root.to_string_lossy().to_string(),
            total_items: outcome.items.len(),
            returned_items: page.len(),
            summary,
            errors: outcome.errors.clone(),
            truncated: outcome.truncated,
            items: page,
        };
        let json = serde_json::to_string_pretty(&report)
            .map_err(|error| CliError::Runtime(error.to_string()))?;
        println!("{json}");
        return Ok(());
    }

    println!("Root: {}", outcome.root.display());
    println!(
        "Records: {} ({} entries, {} bytes)",
        summary.total_items, summary.total_entries, summary.total_bytes
    );
    println!(
        "Managed: {}  Cache: {}  Config: {}  Data: {}  Secrets: {}  Unknown: {}  Special: {}",
        summary.managed,
        summary.cache,
        summary.config,
        summary.data,
        summary.secrets,
        summary.unknown,
        summary.special
    );
    for item in &page {
        println!(
            "{:?}\t{}\t{} bytes",
            item.classification,
            item.path,
            item.effective_subtree_size()
        );
    }
    Ok(())
}

fn reject_redaction(args: &ScanArgs, command: &str) -> Result<(), CliError> {
    if args.redact_secrets {
        Err(CliError::usage(&format!(
            "--redact-secrets is only valid for the scan command, not {command}: \
             redacted paths cannot be used to build a backup"
        )))
    } else {
        Ok(())
    }
}

/// Runs the CLI (or the MCP server when invoked without a subcommand).
pub async fn run() -> Result<(), CliError> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&argv)? {
        Command::Help => {
            print!("{USAGE}");
            Ok(())
        }
        Command::Version => {
            println!("nix-migrate {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Serve => run_server()
            .await
            .map_err(|error| CliError::Runtime(error.to_string())),
        Command::Scan(args) => {
            let outcome = execute_scan(&args)?;
            print_scan(&args, &outcome)
        }
        Command::Script(args) => {
            reject_redaction(&args, "script")?;
            let outcome = execute_scan(&args)?;
            print!("{}", generate_backup_script(&outcome.items));
            Ok(())
        }
        Command::Checklist(args) => {
            reject_redaction(&args, "checklist")?;
            let outcome = execute_scan(&args)?;
            print!("{}", generate_restore_checklist(&outcome.items));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(tokens: &[&str]) -> Vec<String> {
        tokens.iter().map(|token| token.to_string()).collect()
    }

    #[test]
    fn no_arguments_starts_the_server() {
        assert_eq!(parse_args(&[]).expect("parse"), Command::Serve);
        assert_eq!(
            parse_args(&args(&["serve"])).expect("parse"),
            Command::Serve
        );
    }

    #[test]
    fn scan_options_parse() {
        let parsed = parse_args(&args(&[
            "scan",
            "/home/user",
            "--json",
            "--max-items",
            "10",
            "--strict",
            "--limit",
            "3",
        ]))
        .expect("parse scan");
        match parsed {
            Command::Scan(scan_args) => {
                assert_eq!(scan_args.path, Some(PathBuf::from("/home/user")));
                assert!(scan_args.json);
                assert_eq!(scan_args.max_items, Some(10));
                assert!(scan_args.strict);
                assert_eq!(scan_args.limit, Some(3));
            }
            other => panic!("expected scan command, got {other:?}"),
        }
    }

    #[test]
    fn invalid_arguments_are_usage_errors() {
        for tokens in [
            vec!["frobnicate"],
            vec!["scan", "--nope"],
            vec!["scan", "--max-items"],
            vec!["scan", "--max-items", "many", "/tmp"],
            vec!["scan", "--max-depth", "0", "/tmp"],
            vec!["scan", "/tmp", "/var"],
            vec!["script", "--json", "/tmp"],
            vec!["serve", "extra"],
        ] {
            let result = parse_args(&args(&tokens));
            assert!(
                matches!(result, Err(CliError::Usage(_))),
                "expected usage error for {tokens:?}, got {result:?}"
            );
        }
    }
}
