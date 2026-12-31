use crate::ast::{create_parser_for_file, is_test_file_path};
use crate::glob::normalize_path;
use crate::types::{AssumptionCategory, AssumptionFinding, DiffFile, Severity};
use rayon::prelude::*;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "arrow_function"
            | "function_expression"
            | "method_definition"
            | "generator_function_declaration"
    )
}

fn is_provably_guarded_non_null(non_null_node: Node<'_>, src: &[u8]) -> bool {
    let Some(inner) = non_null_node.named_child(0) else {
        return false;
    };
    let inner_txt = inner.utf8_text(src).unwrap_or("").trim();

    static RISKY_CALL_RE: OnceLock<Regex> = OnceLock::new();
    let risky_re = RISKY_CALL_RE
        .get_or_init(|| Regex::new(r"\.(?:find|get|pop|shift|at)\s*\([^)]*\)$").unwrap());

    if inner_txt.contains("process.env") || risky_re.is_match(inner_txt) {
        return false;
    }

    if inner.kind() == "subscript_expression" {
        let Some(obj_node) = inner.child_by_field_name("object") else {
            return false;
        };
        let Some(idx_node) = inner.child_by_field_name("index") else {
            return false;
        };
        let arr_txt = obj_node.utf8_text(src).unwrap_or("").trim();
        let idx_txt = idx_node.utf8_text(src).unwrap_or("").trim();

        // `str.split(...)[0]!` is guaranteed non-empty in JS
        if idx_txt == "0" && arr_txt.contains(".split(") {
            return true;
        }

        let mut cur_opt = non_null_node.parent();
        while let Some(cur) = cur_opt {
            let ck = cur.kind();
            if ck == "for_statement" || ck == "while_statement" {
                let cond_txt = cur
                    .child_by_field_name("condition")
                    .and_then(|c| c.utf8_text(src).ok())
                    .unwrap_or("");
                if idx_node.kind() == "identifier"
                    && (cond_txt.contains(&format!("{idx_txt} < {arr_txt}.length"))
                        || cond_txt.contains(&format!("{idx_txt} <= {arr_txt}.length - 1"))
                        || cond_txt.contains("lo <= hi"))
                {
                    return true;
                }
            }

            if ck == "ternary_expression" {
                if let (Some(cond), Some(conseq)) = (
                    cur.child_by_field_name("condition"),
                    cur.child_by_field_name("consequence"),
                ) {
                    if conseq.start_byte() <= non_null_node.start_byte()
                        && non_null_node.end_byte() <= conseq.end_byte()
                        && cond.utf8_text(src).unwrap_or("").contains(arr_txt)
                    {
                        return true;
                    }
                }
            }

            if ck == "if_statement" {
                if let (Some(cond), Some(conseq)) = (
                    cur.child_by_field_name("condition"),
                    cur.child_by_field_name("consequence"),
                ) {
                    if conseq.start_byte() <= non_null_node.start_byte()
                        && non_null_node.end_byte() <= conseq.end_byte()
                    {
                        let ct = cond
                            .utf8_text(src)
                            .unwrap_or("")
                            .trim()
                            .trim_start_matches('(')
                            .trim_end_matches(')')
                            .trim();
                        if ct == arr_txt
                            || ct.contains(&format!("{arr_txt} &&"))
                            || ct.contains(&format!("&& {arr_txt}"))
                            || ct.contains(&format!("{arr_txt}.length >"))
                            || ct.contains(&format!("{arr_txt}.length >="))
                            || ct.contains(&format!("{arr_txt}.length !== 0"))
                        {
                            return true;
                        }
                    }
                }
            }

            if ck == "statement_block" && idx_node.kind() == "number" {
                let mut bc = cur.walk();
                for stmt in cur.named_children(&mut bc) {
                    if stmt.start_byte() >= non_null_node.start_byte() {
                        break;
                    }
                    if stmt.kind() == "if_statement" {
                        let cond_txt = stmt
                            .child_by_field_name("condition")
                            .and_then(|c| c.utf8_text(src).ok())
                            .unwrap_or("");
                        let then_txt = stmt
                            .child_by_field_name("consequence")
                            .and_then(|c| c.utf8_text(src).ok())
                            .unwrap_or("");
                        let exits = ["return", "continue", "break", "throw"]
                            .iter()
                            .any(|kw| then_txt.contains(kw));
                        if exits
                            && (cond_txt.contains(&format!("!{arr_txt}"))
                                || cond_txt.contains(&format!("{arr_txt}.length === 0"))
                                || cond_txt.contains(&format!("{arr_txt}.length <")))
                        {
                            return true;
                        }
                    }
                }
            }

            if is_function_like(ck) {
                break;
            }
            cur_opt = cur.parent();
        }
        return false;
    }

    if inner.kind() == "member_expression" || inner.kind() == "identifier" {
        let mut cur_opt = non_null_node.parent();
        while let Some(cur) = cur_opt {
            if cur.kind() == "if_statement" {
                if let (Some(cond), Some(conseq)) = (
                    cur.child_by_field_name("condition"),
                    cur.child_by_field_name("consequence"),
                ) {
                    if conseq.start_byte() <= non_null_node.start_byte()
                        && non_null_node.end_byte() <= conseq.end_byte()
                    {
                        let ct = cond
                            .utf8_text(src)
                            .unwrap_or("")
                            .trim()
                            .trim_start_matches('(')
                            .trim_end_matches(')')
                            .trim();
                        if ct == inner_txt || ct.starts_with(&format!("{inner_txt} &&")) {
                            return true;
                        }
                    }
                }
            }
            cur_opt = cur.parent();
        }
    }

    false
}

#[allow(clippy::too_many_lines)]
fn analyze_file_assumptions(
    rel: &str,
    content: &str,
    allowed_lines: Option<&BTreeSet<usize>>,
) -> Vec<OmitIdAssumption> {
    let mut out: Vec<OmitIdAssumption> = Vec::new();
    let lines: Vec<&str> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let snippet_at = |ln: usize| -> String {
        lines
            .get(ln.saturating_sub(1))
            .map(|s| s.trim().chars().take(140).collect())
            .unwrap_or_default()
    };

    let mut push = |item: OmitIdAssumption| {
        if let Some(allowed) = allowed_lines {
            if !allowed.is_empty() && !allowed.contains(&item.line) {
                return;
            }
        }
        out.push(item);
    };

    static JS_TS_RE: OnceLock<Regex> = OnceLock::new();
    static LOG_RE: OnceLock<Regex> = OnceLock::new();
    static MONEY_RE: OnceLock<Regex> = OnceLock::new();
    static FLOAT_RE: OnceLock<Regex> = OnceLock::new();
    static SAFE_MONEY_RE: OnceLock<Regex> = OnceLock::new();
    static DATE_ISO_RE: OnceLock<Regex> = OnceLock::new();
    static DATE_TZ_RE: OnceLock<Regex> = OnceLock::new();
    static MUTABLE_INIT_RE: OnceLock<Regex> = OnceLock::new();
    static SAFE_NAME_RE: OnceLock<Regex> = OnceLock::new();
    static UPPER_CONST_RE: OnceLock<Regex> = OnceLock::new();
    static CURRENCY_FALLBACK_RE: OnceLock<Regex> = OnceLock::new();
    static IDENT_FIELD_RE: OnceLock<Regex> = OnceLock::new();
    static SEC_CTX_RE: OnceLock<Regex> = OnceLock::new();
    static CORS_RE: OnceLock<Regex> = OnceLock::new();
    static SLICE_RE: OnceLock<Regex> = OnceLock::new();
    static PY_EXCEPT_RE: OnceLock<Regex> = OnceLock::new();
    static PY_REQ_RE: OnceLock<Regex> = OnceLock::new();
    static RS_UNWRAP_RE: OnceLock<Regex> = OnceLock::new();
    static RS_UNSAFE_RE: OnceLock<Regex> = OnceLock::new();
    static GO_DISCARD_RE: OnceLock<Regex> = OnceLock::new();

    let js_ts_re = JS_TS_RE.get_or_init(|| Regex::new(r"\.[cm]?[jt]sx?$").unwrap());
    let log_re = LOG_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:logger|log|console\.(?:error|warn)|sentry|captureException|reportError)\b").unwrap()
    });
    let money_re = MONEY_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:price|amount|balance|total|fee|tax|subtotal|discount|rate|usd|eur|currency|cost|payout)\b").unwrap()
    });
    let float_re = FLOAT_RE.get_or_init(|| Regex::new(r"\b\d+\.\d+\b").unwrap());
    let safe_money_re =
        SAFE_MONEY_RE.get_or_init(|| Regex::new(r"(?i)cents|minorUnits|BigInt|Decimal").unwrap());
    let date_iso_re = DATE_ISO_RE.get_or_init(|| Regex::new(r"\d{4}-\d{2}-\d{2}").unwrap());
    let date_tz_re = DATE_TZ_RE.get_or_init(|| Regex::new(r"(?:Z|[+-]\d{2}:?\d{2})$").unwrap());
    let mutable_init_re = MUTABLE_INIT_RE
        .get_or_init(|| Regex::new(r"^new\s+(?:Map|Set)\s*\(|^\[\s*\]$").unwrap());
    let safe_name_re = SAFE_NAME_RE
        .get_or_init(|| Regex::new(r"(?i)cache|regex|pattern|default|config|const").unwrap());
    let upper_const_re = UPPER_CONST_RE.get_or_init(|| Regex::new(r"^[A-Z][A-Z0-9_]+$").unwrap());
    let currency_fallback_re = CURRENCY_FALLBACK_RE
        .get_or_init(|| Regex::new(r#"^['"](?:USD|EUR|GBP)['"]$"#).unwrap());
    let ident_field_re = IDENT_FIELD_RE
        .get_or_init(|| Regex::new(r"(?i)(?:role|permission|tenant|orgId|org_id)").unwrap());
    let sec_ctx_re = SEC_CTX_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:token|secret|id|key|nonce|session|otp|code|password|reset)\b")
            .unwrap()
    });
    let cors_re = CORS_RE.get_or_init(|| {
        Regex::new(r#"(?:Access-Control-Allow-Origin['"]?\s*[:=,]?\s*['"]\*['"]|origin\s*:\s*(?:['"]\*['"]|true))"#).unwrap()
    });
    let slice_re = SLICE_RE.get_or_init(|| {
        Regex::new(r"\.slice\s*\(\s*0\s*,\s*(?:10|20|50|100|500|1000)\s*\)").unwrap()
    });
    let py_except_re = PY_EXCEPT_RE
        .get_or_init(|| Regex::new(r"^\s*except(?:\s+Exception)?\s*:\s*(?:pass|return\s+None)\b").unwrap());
    let py_req_re = PY_REQ_RE
        .get_or_init(|| Regex::new(r"\brequests\.(?:get|post|put|patch|delete)\s*\(").unwrap());
    let rs_unwrap_re = RS_UNWRAP_RE.get_or_init(|| Regex::new(r"\.unwrap\s*\(\s*\)").unwrap());
    let rs_unsafe_re = RS_UNSAFE_RE.get_or_init(|| Regex::new(r"\bunsafe\s*\{").unwrap());
    let go_discard_re = GO_DISCARD_RE.get_or_init(|| Regex::new(r",\s*_\s*:?=\s*\w+").unwrap());

    // 1. Deep TS/JS Tree-sitter AST assumption traversal
    if js_ts_re.is_match(rel) {
        if let Some(mut parser) = create_parser_for_file(rel) {
            if let Some(tree) = parser.parse(content, None) {
                let src = content.as_bytes();
                let mut stack = vec![tree.root_node()];

                while let Some(node) = stack.pop() {
                    let kind = node.kind();
                    let ln = node.start_position().row + 1;

                    // A. Non-null assertions
                    if kind == "non_null_expression" && !is_provably_guarded_non_null(node, src) {
                        let expr_txt = node
                            .named_child(0)
                            .and_then(|c| c.utf8_text(src).ok())
                            .unwrap_or("");
                        let is_high = expr_txt.contains("process.env")
                            || expr_txt.contains(".find(")
                            || expr_txt.contains(".get(");
                        push(OmitIdAssumption {
                            category: AssumptionCategory::Nullability,
                            severity: if is_high {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            file: rel.to_string(),
                            line: ln,
                            title: "Non-null assertion assumes value is always present".to_string(),
                            assumption: format!(
                                "Assumes `{expr_txt}` can never be `null` or `undefined` at runtime."
                            ),
                            failure_mode: "Throws an unhandled TypeError or corrupts downstream logic if missing in production.".to_string(),
                            snippet: snippet_at(ln),
                        });
                    }

                    // B. Catch blocks returning silent defaults
                    if kind == "catch_clause" {
                        if let Some(body) = node.child_by_field_name("body") {
                            let body_txt = body.utf8_text(src).unwrap_or("");
                            let has_throw = body_txt.contains("throw ");
                            let has_log = log_re.is_match(body_txt);
                            if !has_throw && !has_log {
                                let mut bc = body.walk();
                                let first_stmt = body
                                    .named_children(&mut bc)
                                    .find(|n| n.kind() != "comment");
                                if let Some(fs_node) = first_stmt {
                                    if fs_node.kind() == "return_statement" {
                                        let ret_val = fs_node
                                            .named_child(0)
                                            .and_then(|r| r.utf8_text(src).ok())
                                            .unwrap_or("undefined");
                                        push(OmitIdAssumption {
                                            category: AssumptionCategory::ErrorHandling,
                                            severity: Severity::High,
                                            file: rel.to_string(),
                                            line: ln,
                                            title: "Silent fallback on error hides failure cause"
                                                .to_string(),
                                            assumption: format!(
                                                "Assumes any thrown exception can be safely treated as `{ret_val}` without logging or alerting."
                                            ),
                                            failure_mode: "Distinguishing transient outages, auth errors, or corrupt input from a legitimate empty/fallback result becomes impossible.".to_string(),
                                            snippet: snippet_at(ln),
                                        });
                                    }
                                }
                            }
                        }
                    }

                    // C. Unguarded JSON.parse
                    if kind == "call_expression" {
                        let fn_txt = node
                            .child_by_field_name("function")
                            .and_then(|f| f.utf8_text(src).ok())
                            .unwrap_or("");
                        if fn_txt == "JSON.parse" {
                            let mut cur = node.parent();
                            let mut inside_try = false;
                            while let Some(p) = cur {
                                if p.kind() == "try_statement" {
                                    inside_try = true;
                                    break;
                                }
                                if is_function_like(p.kind()) {
                                    break;
                                }
                                cur = p.parent();
                            }
                            if !inside_try {
                                push(OmitIdAssumption {
                                    category: AssumptionCategory::ErrorHandling,
                                    severity: Severity::Medium,
                                    file: rel.to_string(),
                                    line: ln,
                                    title: "Unguarded JSON.parse assumes well-formed input"
                                        .to_string(),
                                    assumption: "Assumes the input string is always valid JSON and never truncated, HTML, or empty.".to_string(),
                                    failure_mode: "Uncaught SyntaxError crashes the handler or worker on malformed payloads.".to_string(),
                                    snippet: snippet_at(ln),
                                });
                            }
                        }

                        // E. Unbounded Promise.all
                        if fn_txt == "Promise.all" {
                            let arg_txt = node
                                .child_by_field_name("arguments")
                                .and_then(|a| a.named_child(0))
                                .and_then(|x| x.utf8_text(src).ok())
                                .unwrap_or("");
                            if arg_txt.contains(".map(") {
                                push(OmitIdAssumption {
                                    category: AssumptionCategory::ConcurrencyState,
                                    severity: Severity::Medium,
                                    file: rel.to_string(),
                                    line: ln,
                                    title: "Unbounded Promise.all fan-out".to_string(),
                                    assumption: "Assumes the input collection stays small and downstream APIs/DB pools won't be saturated.".to_string(),
                                    failure_mode: "Spikes connection pools, hits rate limits (HTTP 429), or fails the entire batch if a single item rejects.".to_string(),
                                    snippet: snippet_at(ln),
                                });
                            }
                        }

                        // I. Math.random() near token/id/secret
                        if fn_txt == "Math.random" {
                            let start_idx = ln.saturating_sub(3);
                            let end_idx = (ln + 2).min(lines.len());
                            let window = lines[start_idx..end_idx].join(" ");
                            if sec_ctx_re.is_match(&window) {
                                push(OmitIdAssumption {
                                    category: AssumptionCategory::SecurityTrust,
                                    severity: Severity::High,
                                    file: rel.to_string(),
                                    line: ln,
                                    title: "Non-cryptographic Math.random() used in security-sensitive context".to_string(),
                                    assumption: "Assumes Math.random() output is unpredictable and collision-free.".to_string(),
                                    failure_mode: "PRNG state is predictable; attackers can forge tokens/IDs. Use `crypto.randomUUID()` or `crypto.randomBytes()`.".to_string(),
                                    snippet: snippet_at(ln),
                                });
                            }
                        }
                    }

                    // D & H. Binary expressions (float money math & || / ?? fallbacks)
                    if kind == "binary_expression" {
                        let op = node
                            .child_by_field_name("operator")
                            .and_then(|o| o.utf8_text(src).ok())
                            .unwrap_or("");
                        let expr_txt = node.utf8_text(src).unwrap_or("");
                        if matches!(op, "*" | "/" | "+" | "-")
                            && money_re.is_match(expr_txt)
                            && float_re.is_match(expr_txt)
                            && !safe_money_re.is_match(expr_txt)
                        {
                            push(OmitIdAssumption {
                                category: AssumptionCategory::TimeCurrencyLocale,
                                severity: Severity::High,
                                file: rel.to_string(),
                                line: ln,
                                title: "IEEE-754 floating-point math used on monetary value"
                                    .to_string(),
                                assumption: "Assumes binary floating-point arithmetic is exact enough for financial calculations.".to_string(),
                                failure_mode: "Accumulates penny rounding drift (e.g., `0.1 + 0.2 = 0.30000000000000004`), causing ledger mismatches and failed reconciliation.".to_string(),
                                snippet: snippet_at(ln),
                            });
                        }

                        if op == "||" || op == "??" {
                            let left = node
                                .child_by_field_name("left")
                                .and_then(|l| l.utf8_text(src).ok())
                                .unwrap_or("")
                                .trim();
                            let right = node
                                .child_by_field_name("right")
                                .and_then(|r| r.utf8_text(src).ok())
                                .unwrap_or("")
                                .trim();
                            if left.to_ascii_lowercase().contains("currency")
                                && currency_fallback_re.is_match(right)
                            {
                                push(OmitIdAssumption {
                                    category: AssumptionCategory::TimeCurrencyLocale,
                                    severity: Severity::Medium,
                                    file: rel.to_string(),
                                    line: ln,
                                    title: format!("Silently defaults missing currency to {right}"),
                                    assumption: format!(
                                        "Assumes any record missing a currency should be billed/treated as {right}."
                                    ),
                                    failure_mode: "Silently charges or displays wrong currency for international users instead of rejecting invalid input.".to_string(),
                                    snippet: snippet_at(ln),
                                });
                            }

                            let is_quoted_lit = right.len() >= 2
                                && ((right.starts_with('"') && right.ends_with('"'))
                                    || (right.starts_with('\'') && right.ends_with('\'')));
                            if ident_field_re.is_match(left) && is_quoted_lit {
                                push(OmitIdAssumption {
                                    category: AssumptionCategory::SecurityTrust,
                                    severity: Severity::High,
                                    file: rel.to_string(),
                                    line: ln,
                                    title: format!(
                                        "Hardcoded fallback for identity/authorization field (`{left}`)"
                                    ),
                                    assumption: format!(
                                        "Assumes defaulting `{left}` to {right} is safe when absent."
                                    ),
                                    failure_mode: "Can grant unintended tenant/role access or mix customer data under a default tenant.".to_string(),
                                    snippet: snippet_at(ln),
                                });
                            }
                        }
                    }

                    // F. new Date("YYYY-MM-DD") without timezone
                    if kind == "new_expression" {
                        let ctor = node
                            .child_by_field_name("constructor")
                            .and_then(|c| c.utf8_text(src).ok())
                            .unwrap_or("");
                        if ctor == "Date" {
                            if let Some(args) = node.child_by_field_name("arguments") {
                                if args.named_child_count() == 1 {
                                    if let Some(arg0) = args.named_child(0) {
                                        if arg0.kind() == "string" {
                                            let raw_s = arg0.utf8_text(src).unwrap_or("");
                                            let inner = raw_s.trim_matches(['"', '\'']);
                                            if date_iso_re.is_match(inner)
                                                && !date_tz_re.is_match(inner)
                                            {
                                                push(OmitIdAssumption {
                                                    category: AssumptionCategory::TimeCurrencyLocale,
                                                    severity: Severity::Medium,
                                                    file: rel.to_string(),
                                                    line: ln,
                                                    title: "Date string parsed without explicit timezone".to_string(),
                                                    assumption: format!(
                                                        "Assumes local server timezone matches intended timezone for `{inner}`."
                                                    ),
                                                    failure_mode: "Off-by-one-day bugs across UTC vs. local timezones and DST transitions.".to_string(),
                                                    snippet: snippet_at(ln),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // G. Top-level module mutable state
                    if (kind == "lexical_declaration" || kind == "variable_declaration")
                        && node.parent().is_some_and(|p| p.kind() == "program")
                    {
                        let decl_txt = node.utf8_text(src).unwrap_or("").trim_start();
                        let is_let = decl_txt.starts_with("let ");
                        let mut dc = node.walk();
                        for decl in node.named_children(&mut dc) {
                            if decl.kind() == "variable_declarator" {
                                let name = decl
                                    .child_by_field_name("name")
                                    .and_then(|n| n.utf8_text(src).ok())
                                    .unwrap_or("");
                                let init_txt = decl
                                    .child_by_field_name("value")
                                    .and_then(|v| v.utf8_text(src).ok())
                                    .unwrap_or("")
                                    .trim();
                                let is_mut_coll = mutable_init_re.is_match(init_txt);
                                let is_upper_const = !is_let && upper_const_re.is_match(name);
                                if !is_upper_const
                                    && (is_let || is_mut_coll)
                                    && !safe_name_re.is_match(name)
                                {
                                    push(OmitIdAssumption {
                                        category: AssumptionCategory::ConcurrencyState,
                                        severity: Severity::Medium,
                                        file: rel.to_string(),
                                        line: ln,
                                        title: format!("Module-level mutable state (`{name}`)"),
                                        assumption: "Assumes single-process, non-reentrant execution without horizontal scaling or serverless cold restarts.".to_string(),
                                        failure_mode: "Causes cross-request data leaks, race conditions, or lost state across multiple instances.".to_string(),
                                        snippet: snippet_at(ln),
                                    });
                                }
                            }
                        }
                    }

                    // Push children in reverse so pre-order line ordering is preserved
                    let count = node.child_count();
                    for idx in (0..count).rev() {
                        if let Some(ch) = node.child(idx) {
                            stack.push(ch);
                        }
                    }
                }
            }
        }
    }

    // 2. Cross-language line-level silent assumption detectors
    let mut in_rust_test_mod = false;
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        if rel.ends_with(".rs") && trimmed.starts_with("#[cfg(test)]") {
            in_rust_test_mod = true;
        }
        if in_rust_test_mod {
            continue;
        }
        if let Some(allowed) = allowed_lines {
            if !allowed.is_empty() && !allowed.contains(&ln) {
                continue;
            }
        }
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }

        if cors_re.is_match(trimmed) {
            push(OmitIdAssumption {
                category: AssumptionCategory::SecurityTrust,
                severity: Severity::High,
                file: rel.to_string(),
                line: ln,
                title: "Wildcard CORS allows any origin".to_string(),
                assumption: "Assumes this endpoint exposes no sensitive or credentialed data to arbitrary third-party websites.".to_string(),
                failure_mode: "Allows malicious sites to read responses or abuse browser sessions if credentials are enabled.".to_string(),
                snippet: trimmed.chars().take(140).collect(),
            });
        }

        if slice_re.is_match(trimmed) {
            push(OmitIdAssumption {
                category: AssumptionCategory::MagicFallback,
                severity: Severity::Low,
                file: rel.to_string(),
                line: ln,
                title: "Hardcoded slice silently truncates data".to_string(),
                assumption: "Assumes results beyond the hardcoded slice cap can be silently dropped without pagination or signaling.".to_string(),
                failure_mode: "Users or downstream jobs silently miss records once dataset grows past the magic limit.".to_string(),
                snippet: trimmed.chars().take(140).collect(),
            });
        }

        if rel.ends_with(".py") && py_except_re.is_match(line) {
            push(OmitIdAssumption {
                category: AssumptionCategory::ErrorHandling,
                severity: Severity::High,
                file: rel.to_string(),
                line: ln,
                title: "Broad Python exception handler silently ignores errors".to_string(),
                assumption: "Assumes all exceptions in this block are benign and can be ignored."
                    .to_string(),
                failure_mode: "Hides bugs, database outages, and interrupted signals silently."
                    .to_string(),
                snippet: trimmed.chars().take(140).collect(),
            });
        }

        if rel.ends_with(".py") && py_req_re.is_match(line) && !line.contains("timeout") {
            push(OmitIdAssumption {
                category: AssumptionCategory::NetworkResilience,
                severity: Severity::Medium,
                file: rel.to_string(),
                line: ln,
                title: "Python requests call without timeout".to_string(),
                assumption: "Assumes remote endpoint always responds promptly.".to_string(),
                failure_mode: "Worker thread can hang forever on TCP stall.".to_string(),
                snippet: trimmed.chars().take(140).collect(),
            });
        }

        if rel.ends_with(".rs") && !trimmed.starts_with("//") {
            static STR_LIT_RE: OnceLock<Regex> = OnceLock::new();
            let str_re = STR_LIT_RE
                .get_or_init(|| Regex::new(r###"r#*".*?"#*|"([^"\\]|\\.)*""###).unwrap());
            let code_only = str_re.replace_all(trimmed, "\"\"");

            if rs_unwrap_re.is_match(&code_only) {
                let is_static_regex_init = line.contains("Regex::new(")
                    || line.contains("RegexSet::new(")
                    || (code_only.trim().starts_with(".unwrap()")
                        && lines[idx.saturating_sub(30)..=idx].iter().any(|prev| {
                            prev.contains("Regex::new(") || prev.contains("RegexSet::new(")
                        }));
                if !is_static_regex_init {
                    push(OmitIdAssumption {
                        category: AssumptionCategory::ErrorHandling,
                        severity: Severity::High,
                        file: rel.to_string(),
                        line: ln,
                        title: "Rust `.unwrap()` assumes Option/Result is always Some/Ok".to_string(),
                        assumption: "Assumes this operation can never return None or Err at runtime."
                            .to_string(),
                        failure_mode: "Panics and crashes the thread or service instead of propagating a structured error via `?`.".to_string(),
                        snippet: trimmed.chars().take(140).collect(),
                    });
                }
            }

            if rs_unsafe_re.is_match(&code_only) {
                push(OmitIdAssumption {
                    category: AssumptionCategory::SecurityTrust,
                    severity: Severity::High,
                    file: rel.to_string(),
                    line: ln,
                    title: "Rust `unsafe` block bypasses compiler memory safety".to_string(),
                    assumption: "Assumes manual memory/aliasing invariants hold for every caller and input.".to_string(),
                    failure_mode: "Undefined behavior, memory corruption, or security vulnerabilities if invariants are violated.".to_string(),
                    snippet: trimmed.chars().take(140).collect(),
                });
            }
        }

        if rel.ends_with(".go") && go_discard_re.is_match(trimmed) {
            push(OmitIdAssumption {
                category: AssumptionCategory::ErrorHandling,
                severity: Severity::Medium,
                file: rel.to_string(),
                line: ln,
                title: "Go blank identifier `_` discards returned value/error".to_string(),
                assumption: "Assumes the discarded return value or error cannot fail in a meaningful way.".to_string(),
                failure_mode: "Silently proceeds with zero-value data after an I/O, parsing, or authorization error.".to_string(),
                snippet: trimmed.chars().take(140).collect(),
            });
        }
    }

    out
}

struct OmitIdAssumption {
    category: AssumptionCategory,
    severity: Severity,
    file: String,
    line: usize,
    title: String,
    assumption: String,
    failure_mode: String,
    snippet: String,
}

pub fn detect_assumptions(
    repo_root: &Path,
    target_files: &[String],
    diff_files: &[DiffFile],
    scope_to_diff_lines: bool,
) -> Vec<AssumptionFinding> {
    static EXT_RE: OnceLock<Regex> = OnceLock::new();
    let ext_re = EXT_RE.get_or_init(|| Regex::new(r"\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$").unwrap());

    let diff_line_map: BTreeMap<String, BTreeSet<usize>> = if scope_to_diff_lines {
        diff_files
            .iter()
            .map(|df| (normalize_path(&df.path), df.added_line_numbers.clone()))
            .collect()
    } else {
        BTreeMap::new()
    };

    let per_file: Vec<Vec<OmitIdAssumption>> = target_files
        .par_iter()
        .filter_map(|raw_rel| {
            let rel = normalize_path(raw_rel);
            if is_test_file_path(&rel) || !ext_re.is_match(&rel) {
                return None;
            }
            let content = fs::read_to_string(repo_root.join(&rel)).ok()?;
            let allowed = if scope_to_diff_lines {
                diff_line_map.get(&rel)
            } else {
                None
            };
            Some(analyze_file_assumptions(&rel, &content, allowed))
        })
        .collect();

    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    let mut counter = 0usize;

    for batch in per_file {
        for item in batch {
            let key = format!("{}|{}|{}", item.file, item.line, item.title);
            if !seen.insert(key) {
                continue;
            }
            counter += 1;
            findings.push(AssumptionFinding {
                id: format!("ASM-{counter:03}"),
                category: item.category,
                severity: item.severity,
                file: item.file,
                line: item.line,
                title: item.title,
                assumption: item.assumption,
                failure_mode: item.failure_mode,
                snippet: item.snippet,
                source: "deterministic".to_string(),
            });
        }
    }

    findings
}
