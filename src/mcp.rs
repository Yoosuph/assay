use crate::config::load_config;
use crate::engine::run_assay;
use crate::git::find_repo_root;
use crate::types::RunAssayOptions;
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

fn resolve_cwd(args: &Value, default_cwd: &Path) -> PathBuf {
    args.get("cwd")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_cwd.to_path_buf())
}

fn parse_files_arg(args: &Value) -> Option<Vec<String>> {
    args.get("files").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "assay_check",
            "description": "Run Assay multi-layer verification (architectural guardrails, implicit AI assumptions, API contract breakages, blast-radius graph, and Comprehension Gate checklist) on current changes or explicit files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Repository or subproject directory" },
                    "baseRef": { "type": "string", "description": "Optional git base ref (e.g. main, HEAD~1, origin/main...HEAD)" },
                    "staged": { "type": "boolean", "description": "Inspect staged git changes only" },
                    "allFiles": { "type": "boolean", "description": "Scan all project files instead of only git diff" },
                    "files": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit list of relative file paths" },
                    "redteam": { "type": "boolean", "description": "Also execute isolated mutation testing" },
                    "specPath": { "type": "string", "description": "Optional markdown specification file path" }
                }
            }
        },
        {
            "name": "assay_guard",
            "description": "Fast architectural & domain guardrail check against `.assay.yml` and built-in presets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string" },
                    "baseRef": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "allFiles": { "type": "boolean" },
                    "files": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "assay_diff",
            "description": "Analyze git diff for implicit AI assumptions, breaking API contract changes, circular test modifications, and blast radius.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string" },
                    "baseRef": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "files": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "assay_redteam",
            "description": "Run isolated parallel blast-radius-targeted mutation testing and generate adversarial edge-case test probes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string" },
                    "baseRef": { "type": "string" },
                    "allFiles": { "type": "boolean" },
                    "files": { "type": "array", "items": { "type": "string" } },
                    "testCommand": { "type": "string" },
                    "maxMutants": { "type": "integer" },
                    "concurrency": { "type": "integer" }
                }
            }
        },
        {
            "name": "assay_blast_radius",
            "description": "Compute reverse-dependency blast radius, impacted entrypoints, and touched side effects (database, network, auth, money/billing, etc.).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cwd": { "type": "string" },
                    "baseRef": { "type": "string" },
                    "staged": { "type": "boolean" },
                    "files": { "type": "array", "items": { "type": "string" } }
                }
            }
        }
    ])
}

/// Pure JSON-RPC handler for Assay MCP messages. Returns `None` for notifications without an `id`.
pub fn handle_mcp_request(req: &Value, default_cwd: &Path) -> Option<Value> {
    // Notifications have no `id` and expect no response frame
    let req_id = req.get("id")?.clone();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    match method {
        "initialize" => {
            let client_ver = req
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {},
                        "resources": {}
                    },
                    "serverInfo": {
                        "name": "assay-verify",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": [
                    {
                        "uri": "assay://config",
                        "name": "Assay Active Configuration",
                        "description": "Effective `.assay.yml` configuration and merged guardrail rules",
                        "mimeType": "application/json"
                    }
                ]
            }
        })),
        "resources/read" => {
            let uri = req
                .pointer("/params/uri")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if uri == "assay://config" {
                let root = find_repo_root(default_cwd);
                match load_config(&root, None) {
                    Ok(loaded) => {
                        let text = serde_json::to_string_pretty(&loaded.config)
                            .unwrap_or_else(|_| "{}".to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "contents": [{
                                    "uri": "assay://config",
                                    "mimeType": "application/json",
                                    "text": text
                                }]
                            }
                        }))
                    }
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32603, "message": err }
                    })),
                }
            } else {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": format!("Unknown resource URI: {uri}") }
                }))
            }
        }
        "tools/call" => {
            let tool_name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let cwd = resolve_cwd(&args, default_cwd);
            let base_ref = args
                .get("baseRef")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let staged = args
                .get("staged")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let all_files = args
                .get("allFiles")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let files = parse_files_arg(&args);

            let opts = match tool_name {
                "assay_check" => RunAssayOptions {
                    cwd,
                    base_ref,
                    staged,
                    all_files,
                    files,
                    spec_path: args
                        .get("specPath")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    run_guardrails: true,
                    run_diff_analysis: true,
                    run_redteam: args
                        .get("redteam")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    ..Default::default()
                },
                "assay_guard" => RunAssayOptions {
                    cwd,
                    base_ref,
                    staged,
                    all_files,
                    files,
                    run_guardrails: true,
                    run_diff_analysis: false,
                    run_redteam: false,
                    ..Default::default()
                },
                "assay_diff" | "assay_blast_radius" => RunAssayOptions {
                    cwd,
                    base_ref,
                    staged,
                    all_files,
                    files,
                    run_guardrails: false,
                    run_diff_analysis: true,
                    run_redteam: false,
                    ..Default::default()
                },
                "assay_redteam" => RunAssayOptions {
                    cwd,
                    base_ref,
                    staged,
                    all_files,
                    files,
                    run_guardrails: false,
                    run_diff_analysis: false,
                    run_redteam: true,
                    test_command: args
                        .get("testCommand")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    max_mutants: args
                        .get("maxMutants")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize),
                    concurrency: args
                        .get("concurrency")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize),
                    ..Default::default()
                },
                other => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32601, "message": format!("Unknown Assay MCP tool: {other}") }
                    }));
                }
            };

            match run_assay(opts) {
                Ok(report) => {
                    let payload = if tool_name == "assay_blast_radius" {
                        serde_json::to_string_pretty(&report.blast_radius)
                            .unwrap_or_else(|_| "{}".to_string())
                    } else {
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    };
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": payload
                            }],
                            "isError": report.summary.verdict == "BLOCK"
                        }
                    }))
                }
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": format!("Assay error: {err}")
                        }],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    NewlineJson,
    ContentLength,
}

/// Runs the Assay MCP server over stdio supporting BOTH modern newline-delimited JSON-RPC
/// (`2024-11-05`+) and classic LSP `Content-Length` header framing.
pub fn start_mcp_server(default_cwd: &Path) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            break; // EOF
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (framing, body_str) = if trimmed.starts_with('{') {
            (FramingMode::NewlineJson, trimmed.to_string())
        } else if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            let len_str = trimmed["content-length:".len()..].trim();
            let Ok(content_len) = len_str.parse::<usize>() else {
                continue;
            };

            // Consume remaining headers up to blank `\r\n` / `\n`
            loop {
                let mut hdr = String::new();
                let n = reader.read_line(&mut hdr)?;
                if n == 0 || hdr.trim().is_empty() {
                    break;
                }
            }

            let mut buf = vec![0u8; content_len];
            reader.read_exact(&mut buf)?;
            (
                FramingMode::ContentLength,
                String::from_utf8_lossy(&buf).into_owned(),
            )
        } else {
            continue;
        };

        let resp_opt = match serde_json::from_str::<Value>(&body_str) {
            Ok(val) => handle_mcp_request(&val, default_cwd),
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            })),
        };

        if let Some(resp) = resp_opt {
            let serialized = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
            match framing {
                FramingMode::NewlineJson => {
                    writer.write_all(serialized.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
                FramingMode::ContentLength => {
                    let header = format!("Content-Length: {}\r\n\r\n", serialized.len());
                    writer.write_all(header.as_bytes())?;
                    writer.write_all(serialized.as_bytes())?;
                    writer.flush()?;
                }
            }
        }
    }

    Ok(())
}
