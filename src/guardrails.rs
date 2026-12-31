use crate::ast::{create_parser_for_file, extract_function_spans};
use crate::glob::{match_any_glob, normalize_path};
use crate::types::{
    DiffFile, FileAnalysis, FileStatus, GuardrailRule, GuardrailViolation, RequireTestCoChange,
    Severity,
};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

pub fn strip_comments_from_line(line: &str) -> String {
    static SLASH_RE: OnceLock<Regex> = OnceLock::new();
    static HASH_RE: OnceLock<Regex> = OnceLock::new();
    let slash_re = SLASH_RE.get_or_init(|| Regex::new(r"(^|[^:])//.*$").unwrap());
    let hash_re = HASH_RE.get_or_init(|| Regex::new(r"(^|\s)#.*$").unwrap());
    let s1 = slash_re.replace(line, "$1");
    hash_re.replace(&s1, "$1").into_owned()
}

pub fn strip_comments_preserve_newlines(content: &str) -> String {
    static BLOCK_RE: OnceLock<Regex> = OnceLock::new();
    let block_re = BLOCK_RE.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
    let no_blocks = block_re.replace_all(content, |caps: &regex::Captures<'_>| {
        caps[0]
            .chars()
            .map(|c| if c == '\n' || c == '\r' { c } else { ' ' })
            .collect::<String>()
    });
    no_blocks
        .split('\n')
        .map(strip_comments_from_line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn get_snippet(lines: &[&str], line_num: usize) -> String {
    lines
        .get(line_num.saturating_sub(1))
        .map(|s| s.trim().chars().take(140).collect())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn evaluate_boundary_rule(
    id: &str,
    name: &str,
    severity: Severity,
    remediation: Option<&str>,
    from: &[String],
    disallow: &[String],
    allow: Option<&[String]>,
    target_files: &[String],
    repo_analyses: &BTreeMap<String, FileAnalysis>,
) -> Vec<GuardrailViolation> {
    let mut violations = Vec::new();
    for rel in target_files {
        if !match_any_glob(rel, from) {
            continue;
        }
        if let Some(al) = allow {
            if !al.is_empty() && match_any_glob(rel, al) {
                continue;
            }
        }
        let Some(analysis) = repo_analyses.get(rel) else {
            continue;
        };

        for imp in &analysis.imports {
            let target = imp.resolved_path.as_deref().unwrap_or(&imp.specifier);
            let matches_disallow = match_any_glob(target, disallow)
                || imp
                    .resolved_path
                    .as_deref()
                    .is_some_and(|rp| match_any_glob(rp, disallow))
                || match_any_glob(&imp.specifier, disallow);

            if !matches_disallow {
                continue;
            }
            if let Some(al) = allow {
                if match_any_glob(target, al) || match_any_glob(&imp.specifier, al) {
                    continue;
                }
            }

            let resolved_suffix = imp
                .resolved_path
                .as_deref()
                .map(|rp| format!(" ({rp})"))
                .unwrap_or_default();
            violations.push(GuardrailViolation {
                rule_id: id.to_string(),
                rule_name: name.to_string(),
                rule_type: "boundary".to_string(),
                severity,
                file: rel.clone(),
                line: imp.line,
                column: None,
                message: format!(
                    "Architectural boundary violation: `{rel}` imports disallowed target `{}`{resolved_suffix}.",
                    imp.specifier
                ),
                snippet: Some(format!("import ... from \"{}\"", imp.specifier)),
                remediation: Some(
                    remediation
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| {
                            format!(
                                "Route this interaction through an allowed boundary module instead of importing `{}` directly.",
                                imp.specifier
                            )
                        }),
                ),
            });
        }
    }
    violations
}

#[allow(clippy::too_many_arguments)]
fn evaluate_forbid_pattern_rule(
    id: &str,
    name: &str,
    description: Option<&str>,
    severity: Severity,
    remediation: Option<&str>,
    files: &[String],
    exclude: Option<&[String]>,
    pattern: &str,
    ignore_comments: bool,
    multiline: bool,
    repo_root: &Path,
    target_files: &[String],
    diff_line_filter: Option<&BTreeMap<String, BTreeSet<usize>>>,
) -> Vec<GuardrailViolation> {
    let mut violations = Vec::new();
    let is_multiline = multiline || pattern.contains("\\n") || pattern.contains("[\\s\\S]");
    let Ok(regex) = RegexBuilder::new(pattern).multi_line(is_multiline).build() else {
        return violations;
    };

    for rel in target_files {
        if !match_any_glob(rel, files) {
            continue;
        }
        if let Some(ex) = exclude {
            if match_any_glob(rel, ex) {
                continue;
            }
        }
        let Ok(content) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        let allowed_lines = diff_line_filter.and_then(|m| m.get(rel));

        if is_multiline {
            let normalized = content.replace("\r\n", "\n");
            let searchable = if ignore_comments {
                strip_comments_preserve_newlines(&normalized)
            } else {
                normalized.clone()
            };

            let mut line_starts = vec![0usize];
            for (idx, b) in searchable.bytes().enumerate() {
                if b == b'\n' {
                    line_starts.push(idx + 1);
                }
            }
            let line_at_offset = |off: usize| -> usize {
                match line_starts.binary_search(&off) {
                    Ok(idx) => idx + 1,
                    Err(idx) => idx.max(1),
                }
            };

            for mat in regex.find_iter(&searchable) {
                if mat.is_empty() {
                    continue;
                }
                let start_line = line_at_offset(mat.start());
                let end_line = line_at_offset(mat.end().saturating_sub(1));
                if let Some(allowed) = allowed_lines {
                    if !allowed.is_empty()
                        && !(start_line..=end_line).any(|ln| allowed.contains(&ln))
                    {
                        continue;
                    }
                }
                let raw_slice = normalized
                    .get(mat.start()..mat.end())
                    .unwrap_or(mat.as_str());
                let snippet: String = raw_slice
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(140)
                    .collect();

                violations.push(GuardrailViolation {
                    rule_id: id.to_string(),
                    rule_name: name.to_string(),
                    rule_type: "forbid-pattern".to_string(),
                    severity,
                    file: rel.clone(),
                    line: start_line,
                    column: None,
                    message: description
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| format!("Forbidden pattern matched ({name}).")),
                    snippet: Some(snippet),
                    remediation: remediation.map(|r| r.to_string()),
                });
            }
            continue;
        }

        let lines: Vec<&str> = content.split('\n').collect();
        for (idx, raw_line) in lines.iter().enumerate() {
            let line_num = idx + 1;
            if let Some(allowed) = allowed_lines {
                if !allowed.is_empty() && !allowed.contains(&line_num) {
                    continue;
                }
            }
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let test_line = if ignore_comments {
                strip_comments_from_line(line)
            } else {
                line.to_string()
            };
            if test_line.trim().is_empty() {
                continue;
            }
            if regex.is_match(&test_line) {
                violations.push(GuardrailViolation {
                    rule_id: id.to_string(),
                    rule_name: name.to_string(),
                    rule_type: "forbid-pattern".to_string(),
                    severity,
                    file: rel.clone(),
                    line: line_num,
                    column: None,
                    message: description
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| format!("Forbidden pattern matched ({name}).")),
                    snippet: Some(line.trim().chars().take(140).collect()),
                    remediation: remediation.map(|r| r.to_string()),
                });
            }
        }
    }

    violations
}

#[allow(clippy::too_many_arguments)]
fn evaluate_require_pattern_rule(
    id: &str,
    name: &str,
    description: Option<&str>,
    severity: Severity,
    remediation: Option<&str>,
    files: &[String],
    exclude: Option<&[String]>,
    when: &str,
    require: &str,
    scope: &str,
    repo_root: &Path,
    target_files: &[String],
    diff_line_filter: Option<&BTreeMap<String, BTreeSet<usize>>>,
) -> Vec<GuardrailViolation> {
    let mut violations = Vec::new();
    let (Ok(when_re), Ok(req_re)) = (Regex::new(when), Regex::new(require)) else {
        return violations;
    };

    for rel in target_files {
        if !match_any_glob(rel, files) {
            continue;
        }
        if let Some(ex) = exclude {
            if match_any_glob(rel, ex) {
                continue;
            }
        }
        let Ok(content) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        let lines: Vec<&str> = content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let allowed_lines = diff_line_filter.and_then(|m| m.get(rel));

        if scope == "file" {
            let clean = strip_comments_preserve_newlines(&content);
            if when_re.is_match(&clean) && !req_re.is_match(&clean) {
                let line_num = lines
                    .iter()
                    .position(|l| when_re.is_match(&strip_comments_from_line(l)))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                violations.push(GuardrailViolation {
                    rule_id: id.to_string(),
                    rule_name: name.to_string(),
                    rule_type: "require-pattern".to_string(),
                    severity,
                    file: rel.clone(),
                    line: line_num,
                    column: None,
                    message: description.map(|d| d.to_string()).unwrap_or_else(|| {
                        format!(
                            "Invariant violated in `{rel}`: matched trigger `{when}` without required guard `{require}`."
                        )
                    }),
                    snippet: Some(get_snippet(&lines, line_num)),
                    remediation: remediation.map(|r| r.to_string()),
                });
            }
            continue;
        }

        if scope == "line" {
            for (idx, line) in lines.iter().enumerate() {
                let line_num = idx + 1;
                if let Some(allowed) = allowed_lines {
                    if !allowed.is_empty() && !allowed.contains(&line_num) {
                        continue;
                    }
                }
                let clean = strip_comments_from_line(line);
                if when_re.is_match(&clean) && !req_re.is_match(&clean) {
                    violations.push(GuardrailViolation {
                        rule_id: id.to_string(),
                        rule_name: name.to_string(),
                        rule_type: "require-pattern".to_string(),
                        severity,
                        file: rel.clone(),
                        line: line_num,
                        column: None,
                        message: description.map(|d| d.to_string()).unwrap_or_else(|| {
                            format!("Line matched `{when}` without required `{require}`.")
                        }),
                        snippet: Some(line.trim().chars().take(140).collect()),
                        remediation: remediation.map(|r| r.to_string()),
                    });
                }
            }
            continue;
        }

        // Function scope using native Tree-sitter spans across TS, JS, Python, Go, and Rust!
        let spans = extract_function_spans(rel, &content);
        if !spans.is_empty() {
            for span in spans {
                if let Some(allowed) = allowed_lines {
                    if !allowed.is_empty()
                        && !(span.start_line..=span.end_line).any(|ln| allowed.contains(&ln))
                    {
                        continue;
                    }
                }
                let clean_span = strip_comments_preserve_newlines(&span.text);
                if when_re.is_match(&clean_span) && !req_re.is_match(&clean_span) {
                    violations.push(GuardrailViolation {
                        rule_id: id.to_string(),
                        rule_name: name.to_string(),
                        rule_type: "require-pattern".to_string(),
                        severity,
                        file: rel.clone(),
                        line: span.start_line,
                        column: None,
                        message: description.map(|d| d.to_string()).unwrap_or_else(|| {
                            format!(
                                "Function `{}` violates invariant \"{name}\": triggers `{when}` without `{require}`.",
                                span.name
                            )
                        }),
                        snippet: Some(get_snippet(&lines, span.start_line)),
                        remediation: remediation.map(|r| r.to_string()),
                    });
                }
            }
        } else {
            let clean = strip_comments_preserve_newlines(&content);
            if when_re.is_match(&clean) && !req_re.is_match(&clean) {
                let line_num = lines
                    .iter()
                    .position(|l| when_re.is_match(&strip_comments_from_line(l)))
                    .map(|i| i + 1)
                    .unwrap_or(1);
                violations.push(GuardrailViolation {
                    rule_id: id.to_string(),
                    rule_name: name.to_string(),
                    rule_type: "require-pattern".to_string(),
                    severity,
                    file: rel.clone(),
                    line: line_num,
                    column: None,
                    message: description
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| format!("Invariant \"{name}\" violated in `{rel}`.")),
                    snippet: Some(get_snippet(&lines, line_num)),
                    remediation: remediation.map(|r| r.to_string()),
                });
            }
        }
    }

    violations
}

#[allow(clippy::too_many_arguments)]
fn evaluate_ast_invariant_rule(
    id: &str,
    name: &str,
    severity: Severity,
    remediation: Option<&str>,
    files: Option<&[String]>,
    exclude: Option<&[String]>,
    check: &str,
    repo_root: &Path,
    target_files: &[String],
    diff_line_filter: Option<&BTreeMap<String, BTreeSet<usize>>>,
) -> Vec<GuardrailViolation> {
    let mut violations = Vec::new();
    let default_globs = vec!["**/*.{ts,tsx,js,jsx,mts,mjs}".to_string()];
    let file_globs = files.unwrap_or(&default_globs);

    static JS_TS_RE: OnceLock<Regex> = OnceLock::new();
    static LOOP_CAP_RE: OnceLock<Regex> = OnceLock::new();
    static TIMEOUT_RE: OnceLock<Regex> = OnceLock::new();

    let js_ts_re = JS_TS_RE.get_or_init(|| Regex::new(r"\.[cm]?[jt]sx?$").unwrap());
    let loop_cap_re = LOOP_CAP_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:max|limit|attempts|retries|deadline|timeout|count)\b").unwrap()
    });
    let timeout_re = TIMEOUT_RE.get_or_init(|| {
        Regex::new(r"\bsignal\b|\btimeout\b|AbortSignal|AbortController").unwrap()
    });

    for rel in target_files {
        if !js_ts_re.is_match(rel) {
            continue;
        }
        if !match_any_glob(rel, file_globs) {
            continue;
        }
        if let Some(ex) = exclude {
            if match_any_glob(rel, ex) {
                continue;
            }
        }

        let Ok(content) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        let Some(mut parser) = create_parser_for_file(rel) else {
            continue;
        };
        let Some(tree) = parser.parse(&content, None) else {
            continue;
        };

        let src = content.as_bytes();
        let lines: Vec<&str> = content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let allowed_lines = diff_line_filter.and_then(|m| m.get(rel));

        #[allow(clippy::too_many_arguments)]
        fn visit(
            node: Node<'_>,
            src: &[u8],
            check: &str,
            id: &str,
            name: &str,
            severity: Severity,
            remediation: Option<&str>,
            rel: &str,
            lines: &[&str],
            allowed_lines: Option<&BTreeSet<usize>>,
            loop_cap_re: &Regex,
            timeout_re: &Regex,
            out: &mut Vec<GuardrailViolation>,
        ) {
            let mut report = |n: Node<'_>, msg: String| {
                let pos = n.start_position();
                let line_num = pos.row + 1;
                if let Some(allowed) = allowed_lines {
                    if !allowed.is_empty() && !allowed.contains(&line_num) {
                        return;
                    }
                }
                out.push(GuardrailViolation {
                    rule_id: id.to_string(),
                    rule_name: name.to_string(),
                    rule_type: "ast-invariant".to_string(),
                    severity,
                    file: rel.to_string(),
                    line: line_num,
                    column: Some(pos.column + 1),
                    message: msg,
                    snippet: Some(get_snippet(lines, line_num)),
                    remediation: remediation.map(|r| r.to_string()),
                });
            };

            let kind = node.kind();
            match check {
                "no-empty-catch" => {
                    if kind == "catch_clause" {
                        if let Some(body) = node.child_by_field_name("body") {
                            let mut has_stmt = false;
                            let mut c = body.walk();
                            for ch in body.named_children(&mut c) {
                                if ch.kind() != "comment" {
                                    has_stmt = true;
                                    break;
                                }
                            }
                            if !has_stmt {
                                report(
                                    node,
                                    "Empty `catch` block silently swallows errors — failures become invisible in production.".to_string(),
                                );
                            }
                        }
                    }
                }
                "no-unchecked-env" => {
                    if kind == "non_null_expression" {
                        if let Some(inner) = node.named_child(0) {
                            let txt = inner.utf8_text(src).unwrap_or("");
                            if txt.starts_with("process.env.") || txt.starts_with("process.env[") {
                                report(
                                    node,
                                    format!(
                                        "Non-null assertion on `{txt}!` assumes the environment variable is always configured."
                                    ),
                                );
                            }
                        }
                    }
                }
                "no-broad-type-assertion" => {
                    if kind == "as_expression" {
                        let last_child = node.named_child(node.named_child_count().saturating_sub(1));
                        let first_child = node.named_child(0);
                        if let Some(type_node) = last_child {
                            let type_txt = type_node.utf8_text(src).unwrap_or("").trim();
                            if type_txt == "any" {
                                report(
                                    node,
                                    "Broad `as any` type assertion bypasses static type safety."
                                        .to_string(),
                                );
                            } else if let Some(expr_node) = first_child {
                                if expr_node.kind() == "as_expression" {
                                    if let Some(inner_type) = expr_node.named_child(
                                        expr_node.named_child_count().saturating_sub(1),
                                    ) {
                                        if inner_type.utf8_text(src).unwrap_or("").trim()
                                            == "unknown"
                                        {
                                            report(
                                                node,
                                                format!(
                                                    "Double cast `as unknown as {type_txt}` bypasses TypeScript structural verification."
                                                ),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                "no-unbounded-loop" => {
                    if kind == "while_statement" {
                        if let Some(cond) = node.child_by_field_name("condition") {
                            let c_txt = cond
                                .utf8_text(src)
                                .unwrap_or("")
                                .trim()
                                .trim_start_matches('(')
                                .trim_end_matches(')')
                                .trim();
                            if c_txt == "true" {
                                let body_txt = node
                                    .child_by_field_name("body")
                                    .and_then(|b| b.utf8_text(src).ok())
                                    .unwrap_or("");
                                if !loop_cap_re.is_match(body_txt) {
                                    report(
                                        node,
                                        "`while (true)` loop has no obvious retry cap or deadline variable — risk of infinite loop.".to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
                "no-floating-fetch-without-timeout" => {
                    if kind == "call_expression" {
                        if let Some(func) = node.child_by_field_name("function") {
                            if func.utf8_text(src).unwrap_or("") == "fetch" {
                                let opts_txt = node
                                    .child_by_field_name("arguments")
                                    .and_then(|a| a.named_child(1))
                                    .and_then(|o| o.utf8_text(src).ok())
                                    .unwrap_or("");
                                if !timeout_re.is_match(opts_txt) {
                                    report(
                                        node,
                                        "`fetch()` called without an `AbortSignal` or timeout — upstream hang can stall the request indefinitely.".to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
                "no-console-in-prod" if kind == "call_expression" => {
                    if let Some(func) = node.child_by_field_name("function") {
                        if func.utf8_text(src).unwrap_or("") == "console.log" {
                            report(
                                node,
                                "`console.log` left in production source file.".to_string(),
                            );
                        }
                    }
                }
                _ => {}
            }

            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                visit(
                    ch,
                    src,
                    check,
                    id,
                    name,
                    severity,
                    remediation,
                    rel,
                    lines,
                    allowed_lines,
                    loop_cap_re,
                    timeout_re,
                    out,
                );
            }
        }

        visit(
            tree.root_node(),
            src,
            check,
            id,
            name,
            severity,
            remediation,
            rel,
            &lines,
            allowed_lines,
            loop_cap_re,
            timeout_re,
            &mut violations,
        );
    }

    violations
}

#[allow(clippy::too_many_arguments)]
fn evaluate_file_policy_rule(
    id: &str,
    name: &str,
    severity: Severity,
    remediation: Option<&str>,
    max_changed_lines: Option<usize>,
    max_changed_files: Option<usize>,
    require_test_co_change: Option<&RequireTestCoChange>,
    sensitive_paths: Option<&[String]>,
    diff_files: &[DiffFile],
) -> Vec<GuardrailViolation> {
    let mut violations = Vec::new();
    if diff_files.is_empty() {
        return violations;
    }

    let total_changed_lines: usize = diff_files.iter().map(|f| f.additions + f.deletions).sum();

    if let Some(max_lines) = max_changed_lines {
        if total_changed_lines > max_lines {
            violations.push(GuardrailViolation {
                rule_id: id.to_string(),
                rule_name: name.to_string(),
                rule_type: "file-policy".to_string(),
                severity,
                file: diff_files[0].path.clone(),
                line: 1,
                column: None,
                message: format!(
                    "Diff modifies {total_changed_lines} lines (budget: {max_lines}). Large AI-assisted diffs dramatically increase comprehension debt."
                ),
                snippet: None,
                remediation: remediation.map(|r| r.to_string()),
            });
        }
    }

    if let Some(max_files) = max_changed_files {
        if diff_files.len() > max_files {
            violations.push(GuardrailViolation {
                rule_id: id.to_string(),
                rule_name: name.to_string(),
                rule_type: "file-policy".to_string(),
                severity,
                file: diff_files[0].path.clone(),
                line: 1,
                column: None,
                message: format!(
                    "Diff touches {} files (budget: {max_files}).",
                    diff_files.len()
                ),
                snippet: None,
                remediation: remediation.map(|r| r.to_string()),
            });
        }
    }

    if let Some(sens) = sensitive_paths {
        if !sens.is_empty() {
            for df in diff_files {
                if match_any_glob(&df.path, sens) {
                    violations.push(GuardrailViolation {
                        rule_id: id.to_string(),
                        rule_name: name.to_string(),
                        rule_type: "file-policy".to_string(),
                        severity,
                        file: df.path.clone(),
                        line: 1,
                        column: None,
                        message: format!(
                            "Sensitive path modified: `{}` (+{}/-{}). Requires explicit human verification.",
                            df.path, df.additions, df.deletions
                        ),
                        snippet: None,
                        remediation: Some(
                            remediation
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| {
                                    "Ensure domain owner reviews invariants and runs adversarial tests."
                                        .to_string()
                                }),
                        ),
                    });
                }
            }
        }
    }

    if let Some(co) = require_test_co_change {
        let touched_sources: Vec<&DiffFile> = diff_files
            .iter()
            .filter(|d| {
                d.status != FileStatus::Deleted && match_any_glob(&d.path, &co.source_globs)
            })
            .collect();
        let touched_tests = diff_files
            .iter()
            .filter(|d| match_any_glob(&d.path, &co.test_globs))
            .count();
        if !touched_sources.is_empty() && touched_tests == 0 {
            violations.push(GuardrailViolation {
                rule_id: id.to_string(),
                rule_name: name.to_string(),
                rule_type: "file-policy".to_string(),
                severity,
                file: touched_sources[0].path.clone(),
                line: 1,
                column: None,
                message: format!(
                    "Changed {} source file(s) without updating or adding tests.",
                    touched_sources.len()
                ),
                snippet: None,
                remediation: Some(
                    remediation
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| {
                            "Add regression or edge-case tests verifying the new behavior."
                                .to_string()
                        }),
                ),
            });
        }
    }

    violations
}

pub fn evaluate_guardrails(
    repo_root: &Path,
    rules: &[GuardrailRule],
    target_files: &[String],
    diff_files: &[DiffFile],
    repo_analyses: &BTreeMap<String, FileAnalysis>,
    scope_to_diff_lines: bool,
) -> Vec<GuardrailViolation> {
    let diff_line_filter: Option<BTreeMap<String, BTreeSet<usize>>> =
        if scope_to_diff_lines && !diff_files.is_empty() {
            let mut m = BTreeMap::new();
            for df in diff_files {
                if !df.added_line_numbers.is_empty() {
                    m.insert(normalize_path(&df.path), df.added_line_numbers.clone());
                }
            }
            Some(m)
        } else {
            None
        };

    let normalized_targets: Vec<String> = target_files.iter().map(|f| normalize_path(f)).collect();
    let mut violations = Vec::new();

    for rule in rules {
        if !rule.is_enabled() {
            continue;
        }
        match rule {
            GuardrailRule::Boundary {
                id,
                name,
                severity,
                remediation,
                from,
                disallow,
                allow,
                ..
            } => {
                violations.extend(evaluate_boundary_rule(
                    id,
                    name,
                    *severity,
                    remediation.as_deref(),
                    from,
                    disallow,
                    allow.as_deref(),
                    &normalized_targets,
                    repo_analyses,
                ));
            }
            GuardrailRule::ForbidPattern {
                id,
                name,
                description,
                severity,
                remediation,
                files,
                exclude,
                pattern,
                ignore_comments,
                multiline,
                ..
            } => {
                violations.extend(evaluate_forbid_pattern_rule(
                    id,
                    name,
                    description.as_deref(),
                    *severity,
                    remediation.as_deref(),
                    files,
                    exclude.as_deref(),
                    pattern,
                    ignore_comments.unwrap_or(true),
                    multiline.unwrap_or(false),
                    repo_root,
                    &normalized_targets,
                    diff_line_filter.as_ref(),
                ));
            }
            GuardrailRule::RequirePattern {
                id,
                name,
                description,
                severity,
                remediation,
                files,
                exclude,
                when,
                require,
                scope,
                ..
            } => {
                violations.extend(evaluate_require_pattern_rule(
                    id,
                    name,
                    description.as_deref(),
                    *severity,
                    remediation.as_deref(),
                    files,
                    exclude.as_deref(),
                    when,
                    require,
                    scope.as_deref().unwrap_or("function"),
                    repo_root,
                    &normalized_targets,
                    diff_line_filter.as_ref(),
                ));
            }
            GuardrailRule::AstInvariant {
                id,
                name,
                severity,
                remediation,
                files,
                exclude,
                check,
                ..
            } => {
                violations.extend(evaluate_ast_invariant_rule(
                    id,
                    name,
                    *severity,
                    remediation.as_deref(),
                    files.as_deref(),
                    exclude.as_deref(),
                    check,
                    repo_root,
                    &normalized_targets,
                    diff_line_filter.as_ref(),
                ));
            }
            GuardrailRule::FilePolicy {
                id,
                name,
                severity,
                remediation,
                max_changed_lines,
                max_changed_files,
                require_test_co_change,
                sensitive_paths,
                ..
            } => {
                if scope_to_diff_lines {
                    violations.extend(evaluate_file_policy_rule(
                        id,
                        name,
                        *severity,
                        remediation.as_deref(),
                        *max_changed_lines,
                        *max_changed_files,
                        require_test_co_change.as_ref(),
                        sensitive_paths.as_deref(),
                        diff_files,
                    ));
                }
            }
            GuardrailRule::ApiContract { .. } => {}
        }
    }

    let mut seen = BTreeSet::new();
    violations
        .into_iter()
        .filter(|v| {
            seen.insert(format!(
                "{}|{}|{}|{}",
                v.rule_id, v.file, v.line, v.message
            ))
        })
        .collect()
}
