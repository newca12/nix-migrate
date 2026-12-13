//! Black-box tests driving the compiled binary: the MCP stdio protocol
//! end-to-end (initialize -> scan_home -> generate by scan_id) and the CLI
//! subcommands.

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use tempfile::tempdir;

fn fixture_tree() -> tempfile::TempDir {
    let dir = tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join(".config")).expect("config dir");
    fs::write(root.join(".config/app.toml"), "setting = true\n").expect("app.toml");
    fs::create_dir_all(root.join(".ssh")).expect("ssh dir");
    fs::write(root.join(".ssh/id_rsa"), "not-a-real-key").expect("key file");
    fs::create_dir_all(root.join(".cache/blob")).expect("cache dir");
    fs::write(root.join(".cache/blob/data"), "transient").expect("cache file");
    dir
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_nix-migrate")
}

struct McpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpClient {
    fn spawn() -> Self {
        let mut child = Command::new(binary())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn nix-migrate");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        McpClient {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").expect("write to server stdin");
        self.stdin.flush().expect("flush server stdin");
    }

    fn read_response(&mut self, expected_id: u64) -> Value {
        loop {
            let mut line = String::new();
            let read = self
                .stdout
                .read_line(&mut line)
                .expect("read server stdout");
            assert!(
                read > 0,
                "server closed stdout while awaiting id {expected_id}"
            );
            let value: Value = serde_json::from_str(line.trim()).expect("valid JSON-RPC message");
            if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
                return value;
            }
        }
    }

    fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        self.read_response(id)
    }

    fn finish(mut self) {
        drop(self.stdin);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tool_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result should carry a text block")
        .to_string()
}

fn structured(response: &Value) -> Value {
    if let Some(value) = response["result"]["structuredContent"].as_object() {
        return Value::Object(value.clone());
    }
    let text = tool_text(response);
    serde_json::from_str(&text).expect("text block should contain JSON")
}

#[test]
fn mcp_scan_then_generate_by_scan_id() {
    let dir = fixture_tree();
    let mut client = McpClient::spawn();

    let initialize = client.call(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "nix-migrate-integration-test", "version": "0.1.0"},
        }),
    );
    assert!(
        initialize["result"]["serverInfo"].is_object(),
        "initialize should return serverInfo: {initialize}"
    );
    client.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    }));

    let listed = client.call(2, "tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    let mut sorted_names = names.clone();
    sorted_names.sort_unstable();
    assert_eq!(
        sorted_names,
        [
            "generate_backup_script",
            "generate_restore_checklist",
            "scan_home"
        ]
    );
    let scan_tool = tools
        .iter()
        .find(|tool| tool["name"] == "scan_home")
        .expect("scan_home listed");
    assert_eq!(
        scan_tool["annotations"]["readOnlyHint"],
        json!(true),
        "scan_home should advertise itself as read-only: {scan_tool}"
    );

    let scanned = client.call(
        3,
        "tools/call",
        json!({
            "name": "scan_home",
            "arguments": {"path": dir.path().to_str().expect("utf8 path")},
        }),
    );
    let scan = structured(&scanned);
    let scan_id = scan["scan_id"]
        .as_str()
        .expect("scan_id present")
        .to_string();
    // Summary counts records, including the .ssh directory record itself.
    assert_eq!(scan["summary"]["secrets"], json!(2));
    let items = scan["items"].as_array().expect("items array");
    let cache_item = items
        .iter()
        .find(|item| item["relative_path"] == ".cache")
        .expect(".cache should be a collapsed record");
    assert_eq!(cache_item["classification"], "Cache");
    assert_eq!(cache_item["collapsed"], json!(true));
    assert!(
        cache_item["entry_count"].as_u64().expect("entry_count") >= 3,
        "collapsed cache should count its entries: {cache_item}"
    );
    assert!(
        !items
            .iter()
            .any(|item| item["relative_path"].to_string().contains("blob/data")),
        "collapsed cache contents must not be listed: {items:?}"
    );

    // Generation by scan_id: the client never echoes items back.
    let script_response = client.call(
        4,
        "tools/call",
        json!({
            "name": "generate_backup_script",
            "arguments": {"scan_id": scan_id},
        }),
    );
    let script = tool_text(&script_response);
    assert!(
        script.starts_with("#!/usr/bin/env bash"),
        "script text: {script}"
    );
    assert!(script.contains(".config/app.toml"));
    assert!(script.contains(".nix-migrate-manifest.tsv"));
    assert!(
        !script.contains("blob/data"),
        "cache contents must not be backed up"
    );

    let checklist_response = client.call(
        5,
        "tools/call",
        json!({
            "name": "generate_restore_checklist",
            "arguments": {"scan_id": scan_id},
        }),
    );
    let checklist = tool_text(&checklist_response);
    assert!(checklist.contains("config/.config/app.toml"), "{checklist}");
    assert!(checklist.contains("secrets/.ssh/id_rsa"), "{checklist}");

    // Unknown scan ids are rejected rather than silently using stale items.
    let stale = client.call(
        6,
        "tools/call",
        json!({
            "name": "generate_backup_script",
            "arguments": {"scan_id": "scan-9999"},
        }),
    );
    let stale_text = stale.to_string();
    assert!(
        stale_text.contains("unknown or expired scan_id"),
        "unknown scan_id should be rejected clearly: {stale_text}"
    );

    client.finish();
}

#[test]
fn cli_scan_script_and_checklist_subcommands() {
    let dir = fixture_tree();
    let root: &Path = dir.path();

    let scan = Command::new(binary())
        .args(["scan", "--json"])
        .arg(root)
        .output()
        .expect("run cli scan");
    assert!(
        scan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report: Value = serde_json::from_slice(&scan.stdout).expect("scan --json output");
    // Summary counts records, including directory records.
    assert_eq!(report["summary"]["secrets"], json!(2), ".ssh dir + id_rsa");
    assert_eq!(
        report["summary"]["config"],
        json!(2),
        ".config dir + app.toml"
    );
    let items = report["items"].as_array().expect("items");
    assert!(items.iter().any(|item| item["relative_path"] == ".cache"));

    let script = Command::new(binary())
        .args(["script"])
        .arg(root)
        .output()
        .expect("run cli script");
    assert!(script.status.success());
    let script_text = String::from_utf8_lossy(&script.stdout);
    assert!(script_text.starts_with("#!/usr/bin/env bash"));
    assert!(script_text.contains(".ssh/id_rsa"));

    let checklist = Command::new(binary())
        .args(["checklist"])
        .arg(root)
        .output()
        .expect("run cli checklist");
    assert!(checklist.status.success());
    let checklist_text = String::from_utf8_lossy(&checklist.stdout);
    assert!(checklist_text.contains("secrets/.ssh/id_rsa"));

    let bad = Command::new(binary())
        .args(["scan", "--max-depth", "0"])
        .arg(root)
        .output()
        .expect("run cli scan with bad option");
    assert_eq!(bad.status.code(), Some(2), "usage errors exit 2");

    let missing = Command::new(binary())
        .args(["scan"])
        .output()
        .expect("run cli scan without path");
    assert_eq!(missing.status.code(), Some(2));
}
