use crate::ast::{create_parser_for_file, detect_language, is_test_file_path};
use crate::glob::normalize_path;
use crate::probes::generate_deterministic_probes;
use crate::types::{
    DiffFile, FileAnalysis, Language, Mutant, MutantResult, MutationReport,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tree_sitter::Node;

const SANDBOX_SKIP_DIRS: [&str; 11] = [
    ".git",
    "target",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "coverage",
    "dist",
    "build",
    "__pycache__",
    ".assay-cache",
];

const SANDBOX_SYMLINK_DIRS: [&str; 4] = ["node_modules", ".venv", "venv", "vendor"];

#[derive(Debug, Clone)]
struct CandidateMutant {
    line: usize,
    operator: String,
    description: String,
    original: String,
    mutated: String,
    start_offset: usize,
    end_offset: usize,
    priority: u8,
}

fn is_skipped_ast_subtree(kind: &str) -> bool {
    matches!(
        kind,
        "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "import_spec"
            | "use_declaration"
            | "type_alias_declaration"
            | "interface_declaration"
            | "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "comment"
            | "line_comment"
            | "block_comment"
    )
}

fn has_rust_test_attribute(node: Node<'_>, src: &[u8]) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(p) = prev {
        if p.kind() == "attribute_item" {
            let txt = p.utf8_text(src).unwrap_or("");
            if txt.contains("cfg(test)") || txt.contains("#[test") || txt.contains("tokio::test") {
                return true;
            }
            prev = p.prev_sibling();
        } else if p.kind() == "line_comment" || p.kind() == "block_comment" {
            prev = p.prev_sibling();
        } else {
            break;
        }
    }
    false
}

fn is_string_like_node(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    if matches!(
        k,
        "string"
            | "template_string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "char_literal"
    ) {
        return true;
    }
    let txt = node.utf8_text(src).unwrap_or("").trim();
    txt.starts_with('"')
        || txt.starts_with('\'')
        || txt.starts_with('`')
        || txt.starts_with("f\"")
        || txt.starts_with("f'")
        || txt.starts_with("r\"")
        || txt.contains(".to_string()")
        || txt.contains("format!(")
}

fn is_guarded_subscript(node: Node<'_>, src: &[u8]) -> bool {
    if node.kind() != "subscript_expression" {
        return false;
    }
    let (Some(obj), Some(idx)) = (
        node.child_by_field_name("object"),
        node.child_by_field_name("index"),
    ) else {
        return false;
    };
    let arr_txt = obj.utf8_text(src).unwrap_or("").trim();
    let idx_txt = idx.utf8_text(src).unwrap_or("").trim();
    if idx_txt == "0" && arr_txt.contains(".split(") {
        return true;
    }
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(p.kind(), "for_statement" | "while_statement") {
            let cond = p
                .child_by_field_name("condition")
                .and_then(|c| c.utf8_text(src).ok())
                .unwrap_or("");
            if cond.contains(&format!("{idx_txt} < {arr_txt}.length"))
                || cond.contains(&format!("{idx_txt} <= {arr_txt}.length - 1"))
            {
                return true;
            }
        }
        cur = p.parent();
    }
    false
}

/// Generates high-signal syntactically valid AST mutants for a file across TypeScript, JavaScript, Python, Go, and Rust.
pub fn generate_mutants_for_file(
    rel_path: &str,
    content: &str,
    target_lines: Option<&BTreeSet<usize>>,
    max_for_file: usize,
) -> Vec<Mutant> {
    if max_for_file == 0 || content.trim().is_empty() {
        return Vec::new();
    }
    let norm = normalize_path(rel_path);
    let lang = detect_language(&norm);
    if !matches!(
        lang,
        Language::Typescript | Language::Javascript | Language::Python | Language::Go | Language::Rust
    ) {
        return Vec::new();
    }

    let Some(mut parser) = create_parser_for_file(&norm) else {
        return Vec::new();
    };
    let Some(tree) = parser.parse(content, None) else {
        return Vec::new();
    };

    let src = content.as_bytes();
    let mut candidates: Vec<CandidateMutant> = Vec::new();
    let mut seen_spans: BTreeSet<(usize, usize, String)> = BTreeSet::new();

    #[allow(clippy::too_many_arguments)]
    fn push_candidate(
        candidates: &mut Vec<CandidateMutant>,
        seen_spans: &mut BTreeSet<(usize, usize, String)>,
        target_lines: Option<&BTreeSet<usize>>,
        line: usize,
        start_offset: usize,
        end_offset: usize,
        original: &str,
        mutated: String,
        operator: &str,
        description: String,
        priority: u8,
    ) {
        if start_offset >= end_offset || original == mutated {
            return;
        }
        if let Some(allowed) = target_lines {
            if !allowed.is_empty() && !allowed.contains(&line) {
                return;
            }
        }
        if seen_spans.insert((start_offset, end_offset, mutated.clone())) {
            candidates.push(CandidateMutant {
                line,
                operator: operator.to_string(),
                description,
                original: original.to_string(),
                mutated,
                start_offset,
                end_offset,
                priority,
            });
        }
    }

    fn walk(
        node: Node<'_>,
        src: &[u8],
        lang: Language,
        target_lines: Option<&BTreeSet<usize>>,
        candidates: &mut Vec<CandidateMutant>,
        seen_spans: &mut BTreeSet<(usize, usize, String)>,
    ) {
        let kind = node.kind();
        if is_skipped_ast_subtree(kind) {
            return;
        }
        if lang == Language::Rust
            && matches!(kind, "mod_item" | "function_item")
            && has_rust_test_attribute(node, src)
        {
            return;
        }

        let line = node.start_position().row + 1;

        // 1. Guard bypass on `if` conditions
        match lang {
            Language::Typescript | Language::Javascript => {
                if kind == "if_statement" {
                    if let Some(cond) = node.child_by_field_name("condition") {
                        let orig = cond.utf8_text(src).unwrap_or("");
                        let trimmed = orig.trim();
                        if trimmed != "(false)" && trimmed != "(true)" && !orig.contains('\n') {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                cond.start_position().row + 1,
                                cond.start_byte(),
                                cond.end_byte(),
                                orig,
                                "(false)".to_string(),
                                "guard-bypass",
                                format!("Bypass conditional guard `{orig}` -> `(false)`"),
                                1,
                            );
                        }
                    }
                }
            }
            Language::Python => {
                if kind == "if_statement" || kind == "elif_clause" {
                    if let Some(cond) = node.child_by_field_name("condition") {
                        let orig = cond.utf8_text(src).unwrap_or("");
                        let trimmed = orig.trim();
                        if trimmed != "False"
                            && trimmed != "True"
                            && !trimmed.contains("__name__")
                            && !orig.contains('\n')
                        {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                cond.start_position().row + 1,
                                cond.start_byte(),
                                cond.end_byte(),
                                orig,
                                "False".to_string(),
                                "guard-bypass",
                                format!("Bypass conditional guard `{orig}` -> `False`"),
                                1,
                            );
                        }
                    }
                }
            }
            Language::Go => {
                if kind == "if_statement" && node.child_by_field_name("initializer").is_none() {
                    if let Some(cond) = node.child_by_field_name("condition") {
                        let orig = cond.utf8_text(src).unwrap_or("");
                        let trimmed = orig.trim();
                        if trimmed != "false" && trimmed != "true" && !orig.contains('\n') {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                cond.start_position().row + 1,
                                cond.start_byte(),
                                cond.end_byte(),
                                orig,
                                "false".to_string(),
                                "guard-bypass",
                                format!("Bypass conditional guard `{orig}` -> `false`"),
                                1,
                            );
                        }
                    }
                }
            }
            Language::Rust if kind == "if_expression" => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let orig = cond.utf8_text(src).unwrap_or("");
                    let trimmed = orig.trim();
                    if cond.kind() != "let_condition"
                        && !trimmed.starts_with("let ")
                        && trimmed != "false"
                        && trimmed != "true"
                        && !orig.contains('\n')
                    {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            cond.start_position().row + 1,
                            cond.start_byte(),
                            cond.end_byte(),
                            orig,
                            "false".to_string(),
                            "guard-bypass",
                            format!("Bypass conditional guard `{orig}` -> `false`"),
                            1,
                        );
                    }
                }
            }
            _ => {}
        }

        // 2. Binary / Comparison / Logical / Arithmetic expressions
        if kind == "binary_expression" {
            if let Some(op_node) = node.child_by_field_name("operator") {
                let op = op_node.utf8_text(src).unwrap_or("");
                let op_line = op_node.start_position().row + 1;
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");

                match op {
                    "<" => {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            "<=".to_string(),
                            "boundary-shift",
                            "Shift `<` boundary to `<=` (off-by-one)".to_string(),
                            1,
                        );
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            ">=".to_string(),
                            "condition-invert",
                            "Invert `<` comparison to `>=`".to_string(),
                            2,
                        );
                    }
                    "<=" => {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            "<".to_string(),
                            "boundary-shift",
                            "Tighten `<=` boundary to `<` (off-by-one)".to_string(),
                            1,
                        );
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            ">".to_string(),
                            "condition-invert",
                            "Invert `<=` comparison to `>`".to_string(),
                            2,
                        );
                    }
                    ">" => {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            ">=".to_string(),
                            "boundary-shift",
                            "Shift `>` boundary to `>=` (off-by-one)".to_string(),
                            1,
                        );
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            "<=".to_string(),
                            "condition-invert",
                            "Invert `>` comparison to `<=`".to_string(),
                            2,
                        );
                    }
                    ">=" => {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            ">".to_string(),
                            "boundary-shift",
                            "Tighten `>=` boundary to `>` (off-by-one)".to_string(),
                            1,
                        );
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            op,
                            "<".to_string(),
                            "condition-invert",
                            "Invert `>=` comparison to `<`".to_string(),
                            2,
                        );
                    }
                    "===" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "!==".to_string(),
                        "equality-flip",
                        "Flip strict equality `===` to `!==`".to_string(),
                        1,
                    ),
                    "!==" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "===".to_string(),
                        "equality-flip",
                        "Flip strict inequality `!==` to `===`".to_string(),
                        1,
                    ),
                    "==" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "!=".to_string(),
                        "equality-flip",
                        "Flip equality `==` to `!=`".to_string(),
                        1,
                    ),
                    "!=" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "==".to_string(),
                        "equality-flip",
                        "Flip inequality `!=` to `==`".to_string(),
                        1,
                    ),
                    "&&" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "||".to_string(),
                        "logical-flip",
                        "Relax logical conjunction `&&` to `||`".to_string(),
                        2,
                    ),
                    "||" => {
                        // In JS/TS `x || "default"` is fallback; in boolean contexts or when right isn't literal, flip to `&&`
                        let is_js_fallback = matches!(lang, Language::Typescript | Language::Javascript)
                            && right.is_some_and(|r| is_string_like_node(r, src));
                        if is_js_fallback {
                            if let Some(l) = left {
                                let full_orig = node.utf8_text(src).unwrap_or("");
                                let l_txt = l.utf8_text(src).unwrap_or("").trim().to_string();
                                if !full_orig.contains('\n') && !l_txt.is_empty() {
                                    push_candidate(
                                        candidates,
                                        seen_spans,
                                        target_lines,
                                        line,
                                        node.start_byte(),
                                        node.end_byte(),
                                        full_orig,
                                        l_txt,
                                        "fallback-drop",
                                        format!("Drop `||` default fallback in `{full_orig}`"),
                                        2,
                                    );
                                }
                            }
                        } else {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                op_node.start_byte(),
                                op_node.end_byte(),
                                op,
                                "&&".to_string(),
                                "logical-flip",
                                "Tighten logical disjunction `||` to `&&`".to_string(),
                                2,
                            );
                        }
                    }
                    "??" => {
                        if let Some(l) = left {
                            if !is_guarded_subscript(l, src) {
                                let full_orig = node.utf8_text(src).unwrap_or("");
                                let l_txt = l.utf8_text(src).unwrap_or("").trim().to_string();
                                if !full_orig.contains('\n') && !l_txt.is_empty() {
                                    push_candidate(
                                        candidates,
                                        seen_spans,
                                        target_lines,
                                        line,
                                        node.start_byte(),
                                        node.end_byte(),
                                        full_orig,
                                        l_txt,
                                        "nullish-fallback-drop",
                                        format!("Drop `??` nullish fallback in `{full_orig}`"),
                                        2,
                                    );
                                }
                            }
                        }
                    }
                    "+" => {
                        let stringy = left.is_some_and(|l| is_string_like_node(l, src))
                            || right.is_some_and(|r| is_string_like_node(r, src));
                        if !stringy {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                op_node.start_byte(),
                                op_node.end_byte(),
                                op,
                                "-".to_string(),
                                "arithmetic-flip",
                                "Replace arithmetic `+` with `-`".to_string(),
                                2,
                            );
                        }
                    }
                    "-" => push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "+".to_string(),
                        "arithmetic-flip",
                        "Replace arithmetic `-` with `+`".to_string(),
                        2,
                    ),
                    "*" => {
                        let zero_rhs = right
                            .and_then(|r| r.utf8_text(src).ok())
                            .is_some_and(|t| matches!(t.trim(), "0" | "0.0"));
                        if !zero_rhs {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                op_node.start_byte(),
                                op_node.end_byte(),
                                op,
                                "/".to_string(),
                                "arithmetic-flip",
                                "Replace multiplication `*` with `/`".to_string(),
                                3,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        // Python comparison_operator (`a <= b`, `x == y`, `x is None`, `k in d`) & boolean_operator (`and`/`or`)
        if lang == Language::Python && kind == "comparison_operator" {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if !child.is_named() {
                    let op = child.utf8_text(src).unwrap_or("");
                    let op_line = child.start_position().row + 1;
                    match op {
                        "<" => {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                "<=".to_string(),
                                "boundary-shift",
                                "Shift `<` boundary to `<=`".to_string(),
                                1,
                            );
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                ">=".to_string(),
                                "condition-invert",
                                "Invert `<` comparison to `>=`".to_string(),
                                2,
                            );
                        }
                        "<=" => {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                "<".to_string(),
                                "boundary-shift",
                                "Tighten `<=` boundary to `<`".to_string(),
                                1,
                            );
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                ">".to_string(),
                                "condition-invert",
                                "Invert `<=` comparison to `>`".to_string(),
                                2,
                            );
                        }
                        ">" => {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                ">=".to_string(),
                                "boundary-shift",
                                "Shift `>` boundary to `>=`".to_string(),
                                1,
                            );
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                "<=".to_string(),
                                "condition-invert",
                                "Invert `>` comparison to `<=`".to_string(),
                                2,
                            );
                        }
                        ">=" => {
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                ">".to_string(),
                                "boundary-shift",
                                "Tighten `>=` boundary to `>`".to_string(),
                                1,
                            );
                            push_candidate(
                                candidates,
                                seen_spans,
                                target_lines,
                                op_line,
                                child.start_byte(),
                                child.end_byte(),
                                op,
                                "<".to_string(),
                                "condition-invert",
                                "Invert `>=` comparison to `<`".to_string(),
                                2,
                            );
                        }
                        "==" => push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            child.start_byte(),
                            child.end_byte(),
                            op,
                            "!=".to_string(),
                            "equality-flip",
                            "Flip equality `==` to `!=`".to_string(),
                            1,
                        ),
                        "!=" => push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            child.start_byte(),
                            child.end_byte(),
                            op,
                            "==".to_string(),
                            "equality-flip",
                            "Flip inequality `!=` to `==`".to_string(),
                            1,
                        ),
                        "is" => push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            child.start_byte(),
                            child.end_byte(),
                            op,
                            "is not".to_string(),
                            "equality-flip",
                            "Flip `is` identity check to `is not`".to_string(),
                            1,
                        ),
                        "in" => push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            op_line,
                            child.start_byte(),
                            child.end_byte(),
                            op,
                            "not in".to_string(),
                            "equality-flip",
                            "Flip `in` membership check to `not in`".to_string(),
                            1,
                        ),
                        _ => {}
                    }
                }
            }
        }

        if lang == Language::Python && kind == "boolean_operator" {
            if let Some(op_node) = node.child_by_field_name("operator") {
                let op = op_node.utf8_text(src).unwrap_or("");
                let op_line = op_node.start_position().row + 1;
                if op == "and" {
                    push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "or".to_string(),
                        "logical-flip",
                        "Flip Python `and` to `or`".to_string(),
                        2,
                    );
                } else if op == "or" {
                    push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        op_line,
                        op_node.start_byte(),
                        op_node.end_byte(),
                        op,
                        "and".to_string(),
                        "logical-flip",
                        "Flip Python `or` to `and`".to_string(),
                        2,
                    );
                }
            }
        }

        // 3. Unary negation drop (`!expr` -> `expr`, Python `not expr` -> `expr`)
        if kind == "unary_expression" {
            let txt = node.utf8_text(src).unwrap_or("");
            if txt.starts_with('!') && !txt.starts_with("!!") && !txt.contains('\n') {
                let parent_is_bang = node
                    .parent()
                    .is_some_and(|p| p.kind() == "unary_expression" && p.utf8_text(src).unwrap_or("").starts_with('!'));
                if !parent_is_bang {
                    let inner = txt[1..].trim().to_string();
                    if !inner.is_empty() {
                        push_candidate(
                            candidates,
                            seen_spans,
                            target_lines,
                            line,
                            node.start_byte(),
                            node.end_byte(),
                            txt,
                            inner,
                            "negation-drop",
                            format!("Drop boolean negation in `{txt}`"),
                            2,
                        );
                    }
                }
            }
        } else if lang == Language::Python && kind == "not_operator" {
            if let Some(arg) = node.child_by_field_name("argument").or_else(|| node.named_child(0)) {
                let orig = node.utf8_text(src).unwrap_or("");
                let inner = arg.utf8_text(src).unwrap_or("").trim().to_string();
                if !orig.contains('\n') && !inner.is_empty() {
                    push_candidate(
                        candidates,
                        seen_spans,
                        target_lines,
                        line,
                        node.start_byte(),
                        node.end_byte(),
                        orig,
                        inner,
                        "negation-drop",
                        format!("Drop Python `not` negation in `{orig}`"),
                        2,
                    );
                }
            }
        }

        // 4. Boolean literal flips (`true` <-> `false`, `True` <-> `False`)
        if matches!(kind, "true" | "false" | "boolean_literal") {
            let orig = node.utf8_text(src).unwrap_or("");
            let flipped = match orig {
                "true" => Some("false"),
                "false" => Some("true"),
                "True" => Some("False"),
                "False" => Some("True"),
                _ => None,
            };
            if let Some(rep) = flipped {
                push_candidate(
                    candidates,
                    seen_spans,
                    target_lines,
                    line,
                    node.start_byte(),
                    node.end_byte(),
                    orig,
                    rep.to_string(),
                    "boolean-flip",
                    format!("Flip boolean literal `{orig}` -> `{rep}`"),
                    3,
                );
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk(child, src, lang, target_lines, candidates, seen_spans);
        }
    }

    walk(
        tree.root_node(),
        src,
        lang,
        target_lines,
        &mut candidates,
        &mut seen_spans,
    );

    // Diversify selection: prioritize distinct lines first (sorted by priority then line), then remaining
    candidates.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.start_offset.cmp(&b.start_offset))
    });

    let mut chosen: Vec<CandidateMutant> = Vec::new();
    let mut deferred: Vec<CandidateMutant> = Vec::new();
    let mut covered_lines: BTreeSet<usize> = BTreeSet::new();

    for c in candidates {
        if chosen.len() >= max_for_file {
            break;
        }
        if covered_lines.insert(c.line) {
            chosen.push(c);
        } else {
            deferred.push(c);
        }
    }
    for c in deferred {
        if chosen.len() >= max_for_file {
            break;
        }
        chosen.push(c);
    }

    chosen.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.start_offset.cmp(&b.start_offset))
    });

    chosen
        .into_iter()
        .enumerate()
        .map(|(idx, c)| Mutant {
            id: format!("MUT-{:03}", idx + 1),
            file: norm.clone(),
            line: c.line,
            operator: c.operator,
            description: c.description,
            original: c.original,
            mutated: c.mutated,
            start_offset: c.start_offset,
            end_offset: c.end_offset,
        })
        .collect()
}

struct TargetedTestPlan {
    tier1_command: String,
    tier2_command: Option<String>,
    targeted_files: Vec<String>,
}

fn find_blast_radius_tests(
    mutated_files: &BTreeSet<String>,
    repo_analyses: &BTreeMap<String, FileAnalysis>,
) -> (Vec<String>, Vec<String>) {
    let mut reverse_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (file, analysis) in repo_analyses {
        for imp in &analysis.imports {
            if let Some(ref resolved) = imp.resolved_path {
                reverse_deps
                    .entry(resolved.clone())
                    .or_default()
                    .insert(file.clone());
            }
        }
    }

    let mut depth_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for mf in mutated_files {
        depth_map.insert(mf.clone(), 0);
        queue.push_back((mf.clone(), 0));
    }

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= 5 {
            continue;
        }
        if let Some(deps) = reverse_deps.get(&cur) {
            for d in deps {
                if !depth_map.contains_key(d) {
                    depth_map.insert(d.clone(), depth + 1);
                    queue.push_back((d.clone(), depth + 1));
                }
            }
        }
    }

    let mut tier1: BTreeSet<String> = BTreeSet::new();
    let mut tier2: BTreeSet<String> = BTreeSet::new();

    for (file, depth) in &depth_map {
        if *depth == 0 {
            continue;
        }
        let is_test = repo_analyses
            .get(file)
            .map(|a| a.is_test_file)
            .unwrap_or_else(|| is_test_file_path(file));
        if is_test {
            if *depth == 1 {
                tier1.insert(file.clone());
            } else {
                tier2.insert(file.clone());
            }
        }
    }

    // Also include stem-matched unit tests (e.g. `foo.rs` -> `tests/*foo*` or `foo.test.ts`)
    let stems: Vec<String> = mutated_files
        .iter()
        .filter_map(|f| {
            Path::new(f)
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
        })
        .filter(|s| s.len() >= 3 && s != "mod" && s != "lib" && s != "index")
        .collect();

    if !stems.is_empty() {
        for (file, analysis) in repo_analyses {
            if analysis.is_test_file && !tier1.contains(file) {
                let lower = file.to_ascii_lowercase();
                if stems.iter().any(|st| lower.contains(st)) {
                    tier1.insert(file.clone());
                    tier2.remove(file);
                }
            }
        }
    }

    (tier1.into_iter().collect(), tier2.into_iter().collect())
}

fn shell_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn format_runner_command(base_cmd: &str, test_files: &[String]) -> Option<String> {
    if test_files.is_empty() {
        return None;
    }
    let quoted = test_files
        .iter()
        .map(|f| shell_quote(f))
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = base_cmd.trim();

    if trimmed.contains("vitest") {
        let prefix = if trimmed.starts_with("pnpm ") {
            "pnpm vitest run --bail=1"
        } else if trimmed.starts_with("yarn ") {
            "yarn vitest run --bail=1"
        } else {
            "npx vitest run --bail=1"
        };
        return Some(format!("{prefix} {quoted}"));
    }
    if trimmed.contains("jest") {
        let prefix = if trimmed.starts_with("pnpm ") {
            "pnpm jest --bail"
        } else if trimmed.starts_with("yarn ") {
            "yarn jest --bail"
        } else {
            "npx jest --bail"
        };
        return Some(format!("{prefix} {quoted}"));
    }
    if trimmed.starts_with("pytest") {
        return Some(format!("pytest -x {quoted}"));
    }
    if trimmed.starts_with("python3 -m pytest") {
        return Some(format!("python3 -m pytest -x {quoted}"));
    }
    if trimmed.starts_with("python -m pytest") {
        return Some(format!("python -m pytest -x {quoted}"));
    }
    if trimmed.starts_with("node --test") {
        return Some(format!("node --test {quoted}"));
    }
    None
}

fn build_targeted_test_plan(
    base_cmd: &str,
    mutated_files: &BTreeSet<String>,
    repo_analyses: &BTreeMap<String, FileAnalysis>,
) -> TargetedTestPlan {
    let (tier1, tier2) = find_blast_radius_tests(mutated_files, repo_analyses);
    let mut targeted_files = tier1.clone();
    targeted_files.extend(tier2.iter().cloned());

    if let Some(t1_cmd) = format_runner_command(base_cmd, &tier1) {
        let t2_cmd = if !tier2.is_empty() {
            format_runner_command(base_cmd, &tier2).or_else(|| Some(base_cmd.to_string()))
        } else {
            Some(base_cmd.to_string())
        };
        let tier2_command = t2_cmd.filter(|c| c != &t1_cmd);
        return TargetedTestPlan {
            tier1_command: t1_cmd,
            tier2_command,
            targeted_files,
        };
    }

    if let Some(all_targeted_cmd) = format_runner_command(base_cmd, &targeted_files) {
        let tier2_command = if all_targeted_cmd != base_cmd {
            Some(base_cmd.to_string())
        } else {
            None
        };
        return TargetedTestPlan {
            tier1_command: all_targeted_cmd,
            tier2_command,
            targeted_files,
        };
    }

    TargetedTestPlan {
        tier1_command: base_cmd.to_string(),
        tier2_command: None,
        targeted_files,
    }
}

fn copy_dir_for_sandbox(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    fs::create_dir_all(dst_root).map_err(|e| e.to_string())?;
    let entries = fs::read_dir(src_root).map_err(|e| e.to_string())?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if SANDBOX_SKIP_DIRS.contains(&name.as_ref()) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_root.join(&file_name);

        if SANDBOX_SYMLINK_DIRS.contains(&name.as_ref()) {
            let _ = symlink(&src_path, &dst_path);
            continue;
        }

        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            if let Ok(target) = fs::read_link(&src_path) {
                let resolved = if target.is_absolute() {
                    target
                } else {
                    src_root.join(target)
                };
                let _ = symlink(resolved, &dst_path);
            }
        } else if ft.is_dir() {
            copy_dir_for_sandbox(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

struct CmdRunResult {
    exit_code: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    snippet: String,
}

fn kill_process_group(pid: u32) {
    let neg_pid = format!("-{pid}");
    let _ = Command::new("kill")
        .args(["-TERM", &neg_pid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("kill")
        .args(["-KILL", &neg_pid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn run_sandbox_command(
    cmd_str: &str,
    sandbox_dir: &Path,
    cargo_target_dir: Option<&Path>,
    timeout_ms: u64,
) -> CmdRunResult {
    let started = Instant::now();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(cmd_str)
        .current_dir(sandbox_dir)
        .env("CI", "1")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    if let Some(ctd) = cargo_target_dir {
        cmd.env("CARGO_TARGET_DIR", ctd);
    }

    let Ok(mut child) = cmd.spawn() else {
        return CmdRunResult {
            exit_code: None,
            timed_out: false,
            duration_ms: started.elapsed().as_millis() as u64,
            snippet: "Failed to spawn test command shell".to_string(),
        };
    };

    let pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe {
            let _ = p.take(32 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe {
            let _ = p.take(32 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Duration::from_millis(timeout_ms.max(500));
    let mut timed_out = false;
    let mut exit_code = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() >= deadline {
                    timed_out = true;
                    kill_process_group(pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(_) => {
                kill_process_group(pid);
                let _ = child.kill();
                break;
            }
        }
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stderr_bytes),
        String::from_utf8_lossy(&stdout_bytes)
    );
    let snippet = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(260)
        .collect();

    CmdRunResult {
        exit_code,
        timed_out,
        duration_ms,
        snippet,
    }
}

/// Runs isolated parallel 2-tier blast-radius-targeted mutation testing without touching the user's working tree.
#[allow(clippy::too_many_arguments)]
pub fn run_mutation_testing(
    repo_root: &Path,
    target_files: &[String],
    diff_files: &[DiffFile],
    repo_analyses: &BTreeMap<String, FileAnalysis>,
    test_command: Option<&str>,
    max_mutants: usize,
    timeout_ms: u64,
    concurrency: Option<usize>,
    scope_to_diff_lines: bool,
) -> MutationReport {
    let suite_start = Instant::now();
    let probes = generate_deterministic_probes(target_files, repo_analyses);
    let raw_cmd = test_command.unwrap_or("").trim();

    if raw_cmd.is_empty() {
        return MutationReport {
            test_command: "<none>".to_string(),
            total_mutants: 0,
            killed: 0,
            survived: 0,
            timed_out: 0,
            errored: 0,
            mutation_score: 0,
            results: Vec::new(),
            probes,
            targeted_test_files: None,
            duration_ms: Some(suite_start.elapsed().as_millis() as u64),
            skipped_reason: Some(
                "No test command configured in `.assay.yml` or auto-detected.".to_string(),
            ),
        };
    }

    let diff_line_map: BTreeMap<String, BTreeSet<usize>> = if scope_to_diff_lines {
        diff_files
            .iter()
            .map(|df| (normalize_path(&df.path), df.added_line_numbers.clone()))
            .collect()
    } else {
        BTreeMap::new()
    };

    let eligible_files: Vec<String> = target_files
        .iter()
        .map(|f| normalize_path(f))
        .filter(|f| !is_test_file_path(f))
        .filter(|f| {
            matches!(
                detect_language(f),
                Language::Typescript
                    | Language::Javascript
                    | Language::Python
                    | Language::Go
                    | Language::Rust
            )
        })
        .collect();

    if eligible_files.is_empty() || max_mutants == 0 {
        return MutationReport {
            test_command: raw_cmd.to_string(),
            total_mutants: 0,
            killed: 0,
            survived: 0,
            timed_out: 0,
            errored: 0,
            mutation_score: 100,
            results: Vec::new(),
            probes,
            targeted_test_files: None,
            duration_ms: Some(suite_start.elapsed().as_millis() as u64),
            skipped_reason: Some("No eligible non-test source files in target scope.".to_string()),
        };
    }

    let mut original_contents: BTreeMap<String, String> = BTreeMap::new();
    let mut per_file_queues: Vec<VecDeque<Mutant>> = Vec::new();

    for rel in &eligible_files {
        let Ok(content) = fs::read_to_string(repo_root.join(rel)) else {
            continue;
        };
        let allowed_lines = if scope_to_diff_lines {
            diff_line_map.get(rel)
        } else {
            None
        };
        let file_mutants = generate_mutants_for_file(rel, &content, allowed_lines, max_mutants);
        if !file_mutants.is_empty() {
            original_contents.insert(rel.clone(), content);
            per_file_queues.push(file_mutants.into_iter().collect());
        }
    }

    // Round-robin across files so early alphabetical files never starve later files in multi-file diffs
    let mut all_mutants: Vec<Mutant> = Vec::with_capacity(max_mutants);
    loop {
        if all_mutants.len() >= max_mutants {
            break;
        }
        let mut added_in_round = false;
        for q in &mut per_file_queues {
            if all_mutants.len() >= max_mutants {
                break;
            }
            if let Some(m) = q.pop_front() {
                all_mutants.push(m);
                added_in_round = true;
            }
        }
        if !added_in_round {
            break;
        }
    }

    all_mutants.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.start_offset.cmp(&b.start_offset))
    });

    // Re-number global mutant IDs sequentially (`MUT-001` .. `MUT-NNN`)
    for (idx, m) in all_mutants.iter_mut().enumerate() {
        m.id = format!("MUT-{:03}", idx + 1);
    }

    if all_mutants.is_empty() {
        return MutationReport {
            test_command: raw_cmd.to_string(),
            total_mutants: 0,
            killed: 0,
            survived: 0,
            timed_out: 0,
            errored: 0,
            mutation_score: 100,
            results: Vec::new(),
            probes,
            targeted_test_files: None,
            duration_ms: Some(suite_start.elapsed().as_millis() as u64),
            skipped_reason: Some(
                "No high-signal mutation sites found on the targeted lines.".to_string(),
            ),
        };
    }

    let mutated_file_set: BTreeSet<String> = all_mutants.iter().map(|m| m.file.clone()).collect();
    let mut plan = build_targeted_test_plan(raw_cmd, &mutated_file_set, repo_analyses);

    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    let worker_count = concurrency
        .unwrap_or(default_workers)
        .max(1)
        .min(all_mutants.len())
        .min(8);

    // Build isolated temporary worker sandboxes so concurrent workers never touch the real working tree
    let has_cargo = repo_root.join("Cargo.toml").exists();
    let mut sandboxes: Vec<(TempDir, PathBuf, Option<PathBuf>)> = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let Ok(tmp) = TempDir::new() else {
            return MutationReport {
                test_command: raw_cmd.to_string(),
                total_mutants: 0,
                killed: 0,
                survived: 0,
                timed_out: 0,
                errored: 0,
                mutation_score: 0,
                results: Vec::new(),
                probes,
                targeted_test_files: None,
                duration_ms: Some(suite_start.elapsed().as_millis() as u64),
                skipped_reason: Some("Failed creating isolated sandbox directory.".to_string()),
            };
        };
        let work_dir = tmp.path().join("work");
        if let Err(err) = copy_dir_for_sandbox(repo_root, &work_dir) {
            return MutationReport {
                test_command: raw_cmd.to_string(),
                total_mutants: 0,
                killed: 0,
                survived: 0,
                timed_out: 0,
                errored: 0,
                mutation_score: 0,
                results: Vec::new(),
                probes,
                targeted_test_files: None,
                duration_ms: Some(suite_start.elapsed().as_millis() as u64),
                skipped_reason: Some(format!("Failed populating sandbox directory: {err}")),
            };
        }
        let cargo_target = if has_cargo {
            Some(tmp.path().join("cargo-target"))
        } else {
            None
        };
        sandboxes.push((tmp, work_dir, cargo_target));
    }

    // Baseline check in sandbox #0: verify unmodified tests pass before mutating
    {
        let (_, ref sb0_dir, ref sb0_target) = sandboxes[0];
        let baseline = run_sandbox_command(
            &plan.tier1_command,
            sb0_dir,
            sb0_target.as_deref(),
            timeout_ms.max(10_000),
        );
        if baseline.timed_out || baseline.exit_code != Some(0) {
            if plan.tier1_command != raw_cmd {
                // Fallback to user's raw test command if targeted CLI flags weren't accepted
                let fallback = run_sandbox_command(
                    raw_cmd,
                    sb0_dir,
                    sb0_target.as_deref(),
                    timeout_ms.max(10_000),
                );
                if fallback.timed_out || fallback.exit_code != Some(0) {
                    return MutationReport {
                        test_command: raw_cmd.to_string(),
                        total_mutants: 0,
                        killed: 0,
                        survived: 0,
                        timed_out: 0,
                        errored: 0,
                        mutation_score: 0,
                        results: Vec::new(),
                        probes,
                        targeted_test_files: None,
                        duration_ms: Some(suite_start.elapsed().as_millis() as u64),
                        skipped_reason: Some(format!(
                            "Baseline test suite failed prior to mutation ({}).",
                            if fallback.snippet.is_empty() {
                                "non-zero exit"
                            } else {
                                &fallback.snippet
                            }
                        )),
                    };
                }
                plan.tier1_command = raw_cmd.to_string();
                plan.tier2_command = None;
            } else {
                return MutationReport {
                    test_command: raw_cmd.to_string(),
                    total_mutants: 0,
                    killed: 0,
                    survived: 0,
                    timed_out: 0,
                    errored: 0,
                    mutation_score: 0,
                    results: Vec::new(),
                    probes,
                    targeted_test_files: None,
                    duration_ms: Some(suite_start.elapsed().as_millis() as u64),
                    skipped_reason: Some(format!(
                        "Baseline test suite failed prior to mutation ({}).",
                        if baseline.snippet.is_empty() {
                            "non-zero exit"
                        } else {
                            &baseline.snippet
                        }
                    )),
                };
            }
        }
    }

    let next_idx = AtomicUsize::new(0);
    let mutants_ref = &all_mutants;
    let originals_ref = &original_contents;
    let plan_ref = &plan;

    let worker_results: Vec<Vec<(usize, MutantResult)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(sandboxes.len());
        for (_, work_dir, cargo_target) in &sandboxes {
            let next_ref = &next_idx;
            handles.push(s.spawn(move || {
                let mut local_out = Vec::new();
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= mutants_ref.len() {
                        break;
                    }
                    let mutant = &mutants_ref[idx];
                    let Some(orig_src) = originals_ref.get(&mutant.file) else {
                        continue;
                    };

                    let mut mutated_src = String::with_capacity(orig_src.len() + 16);
                    mutated_src.push_str(&orig_src[..mutant.start_offset]);
                    mutated_src.push_str(&mutant.mutated);
                    mutated_src.push_str(&orig_src[mutant.end_offset..]);

                    let target_path = work_dir.join(&mutant.file);
                    if let Err(e) = fs::write(&target_path, &mutated_src) {
                        local_out.push((
                            idx,
                            MutantResult {
                                mutant: mutant.clone(),
                                status: "error".to_string(),
                                duration_ms: 0,
                                output_snippet: Some(e.to_string()),
                            },
                        ));
                        continue;
                    }

                    // Tier 1: run closest blast-radius unit tests with fail-fast
                    let mut run = run_sandbox_command(
                        &plan_ref.tier1_command,
                        work_dir,
                        cargo_target.as_deref(),
                        timeout_ms,
                    );
                    let mut total_ms = run.duration_ms;

                    // Tier 2: if mutant survived Tier 1 and transitive/full suite exists, escalate!
                    if !run.timed_out && run.exit_code == Some(0) {
                        if let Some(ref t2_cmd) = plan_ref.tier2_command {
                            let run2 = run_sandbox_command(
                                t2_cmd,
                                work_dir,
                                cargo_target.as_deref(),
                                timeout_ms,
                            );
                            total_ms += run2.duration_ms;
                            run = run2;
                        }
                    }

                    // Restore clean original file in this worker's sandbox
                    let _ = fs::write(&target_path, orig_src);

                    let (status, snippet) = if run.timed_out {
                        (
                            "timeout".to_string(),
                            Some(format!("Timed out after {timeout_ms}ms (killed)")),
                        )
                    } else if run.exit_code == Some(0) {
                        ("survived".to_string(), None)
                    } else if run.exit_code.is_some() {
                        (
                            "killed".to_string(),
                            if run.snippet.is_empty() {
                                None
                            } else {
                                Some(run.snippet)
                            },
                        )
                    } else {
                        (
                            "error".to_string(),
                            if run.snippet.is_empty() {
                                None
                            } else {
                                Some(run.snippet)
                            },
                        )
                    };

                    local_out.push((
                        idx,
                        MutantResult {
                            mutant: mutant.clone(),
                            status,
                            duration_ms: total_ms,
                            output_snippet: snippet,
                        },
                    ));
                }
                local_out
            }));
        }

        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    let mut indexed_results: Vec<(usize, MutantResult)> =
        worker_results.into_iter().flatten().collect();
    indexed_results.sort_by_key(|(idx, _)| *idx);
    let results: Vec<MutantResult> = indexed_results.into_iter().map(|(_, r)| r).collect();

    let killed = results.iter().filter(|r| r.status == "killed").count();
    let survived = results.iter().filter(|r| r.status == "survived").count();
    let timed_out = results.iter().filter(|r| r.status == "timeout").count();
    let errored = results.iter().filter(|r| r.status == "error").count();
    let total_mutants = results.len();
    let effective_killed = killed + timed_out;
    let denom = total_mutants.saturating_sub(errored);
    let mutation_score = if denom == 0 {
        100
    } else {
        (((effective_killed as f64) / (denom as f64)) * 100.0).round() as u32
    };

    MutationReport {
        test_command: plan.tier1_command,
        total_mutants,
        killed,
        survived,
        timed_out,
        errored,
        mutation_score,
        results,
        probes,
        targeted_test_files: if plan.targeted_files.is_empty() {
            None
        } else {
            Some(plan.targeted_files)
        },
        duration_ms: Some(suite_start.elapsed().as_millis() as u64),
        skipped_reason: None,
    }
}
