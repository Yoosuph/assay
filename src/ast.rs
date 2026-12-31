use crate::glob::normalize_path;
use crate::types::{
    FileAnalysis, FunctionSpan, ImportInfo, InterfaceMemberInfo, Language, ParamInfo,
    SideEffectCategory, SymbolInfo,
};
use rayon::prelude::*;
use regex::{Regex, RegexSet};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::{Node, Parser};

pub fn detect_language(file_path: &str) -> Language {
    let lower = file_path.to_ascii_lowercase();
    if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
    {
        Language::Typescript
    } else if lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        Language::Javascript
    } else if lower.ends_with(".py") {
        Language::Python
    } else if lower.ends_with(".go") {
        Language::Go
    } else if lower.ends_with(".rs") {
        Language::Rust
    } else if lower.ends_with(".sql") {
        Language::Sql
    } else {
        Language::Other
    }
}

pub fn is_test_file_path(file_path: &str) -> bool {
    static TEST_RE: OnceLock<Regex> = OnceLock::new();
    let re = TEST_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|/)(?:__tests__|tests?|spec|specs)/|\.(?:test|spec)\.[cm]?[jt]sx?$|_test\.(?:go|py|rs)$|(?:^|/)test_[^/]+\.py$",
        )
        .unwrap()
    });
    let norm = normalize_path(file_path);
    re.is_match(&norm)
}

pub fn is_likely_entrypoint(file_path: &str, content: &str) -> bool {
    let norm = normalize_path(file_path);
    if is_test_file_path(&norm) {
        return false;
    }
    static ENTRY_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static ENTRY_CODE_RE: OnceLock<Regex> = OnceLock::new();
    let path_re = ENTRY_PATH_RE.get_or_init(|| {
        Regex::new(
            r"(?:^|/)(?:index|main|app|server|cli|handler|route|routes|page|layout|api)\.[cm]?[jt]sx?$|(?:/|^)(?:routes|controllers|handlers|endpoints|pages|api|cmd)/|(?:^|/)(?:main|app|wsgi|asgi|manage)\.py$|(?:^|/)main\.go$|(?:^|/)(?:main|lib)\.rs$",
        )
        .unwrap()
    });
    if path_re.is_match(&norm) {
        return true;
    }
    let code_re = ENTRY_CODE_RE.get_or_init(|| {
        Regex::new(r"\b(?:app|router|server)\.(?:get|post|put|patch|delete|use|listen)\s*\(")
            .unwrap()
    });
    code_re.is_match(content)
}

/// Single-pass SIMD `RegexSet` side-effect detector across all 10 side-effect categories!
pub fn detect_side_effects(file_path: &str, content: &str) -> Vec<SideEffectCategory> {
    let norm = normalize_path(file_path);
    static DOC_SKIP_RE: OnceLock<Regex> = OnceLock::new();
    let doc_re = DOC_SKIP_RE
        .get_or_init(|| Regex::new(r"(?i)(?:\.md|\.txt|\.rst|LICENSE|CHANGELOG|README)$").unwrap());
    if doc_re.is_match(&norm) {
        return Vec::new();
    }

    static CODE_SET: OnceLock<RegexSet> = OnceLock::new();
    static PATH_HINTS: OnceLock<Vec<(SideEffectCategory, Regex)>> = OnceLock::new();

    let code_set = CODE_SET.get_or_init(|| {
        RegexSet::new([
            // 0: Database
            r"(?i)\b(?:prisma|knex|sequelize|drizzle|mongoose|typeorm|pg|mysql|sqlite|sqlx|diesel|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|\.query\s*\(|\.execute\s*\()",
            // 1: Network
            r"(?:\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bsuperagent\b|\bhttp\.request\b|\bhttps\.request\b|\bWebSocket\b|\bgrpc\b|\brequests\.(?:get|post|put|delete)\b|\bhttp\.(?:Get|Post|Do)\b|\bureq::|\breqwest::)",
            // 2: Auth
            r"(?i)\b(?:jwt|jsonwebtoken|passport|oauth|bcrypt|argon2|authorize|authenticate|requireAuth|checkPermission|rbac|session|cookie|bearer|setHeader\s*\(\s*['\x22]Authorization)",
            // 3: Filesystem
            r"(?i)\b(?:fs\.(?:read|write|append|unlink|rm|mkdir|rename|copy|createWriteStream)|fsPromises\.|writeFileSync|readFileSync|os\.Open|os\.WriteFile|std::fs::|fs::(?:read|write|remove|create|copy)|open\s*\([^)]*['\x22][wa])",
            // 4: EnvConfig
            r"\b(?:process\.env|import\.meta\.env|os\.environ|os\.Getenv|std::env::|env::var|dotenv)\b",
            // 5: CryptoSecurity
            r"(?i)\b(?:crypto\.|createHash|createCipher|createHmac|subtle\.|timingSafeEqual|rejectUnauthorized|CORS|helmet|csrf|ring::|hmac|sha2)",
            // 6: QueueEvents
            r"(?i)\b(?:kafka|bullmq|amqp|rabbitmq|sqs|pubsub|eventBus|emit\s*\(|publish\s*\(|enqueue\s*\()",
            // 7: SchemaMigration
            r"(?i)\b(?:ALTER\s+TABLE|CREATE\s+TABLE|DROP\s+TABLE|ADD\s+COLUMN|DROP\s+COLUMN|migration)",
            // 8: MoneyBilling
            r"(?i)\b(?:stripe|paypal|invoice|charge|refund|payout|billing|ledger|balance|transferAmount|currency|amountCents|cents)\b",
            // 9: ProcessExec
            r"(?:\bchild_process\b|\bexecSync\b|\bexecFile\b|\bspawnSync\b|\bspawn\s*\(|\bsubprocess\.|\bos\.system\b|\bexec\.Command\b|\bCommand::new\b)",
        ])
        .unwrap()
    });

    let path_hints = PATH_HINTS.get_or_init(|| {
        vec![
            (
                SideEffectCategory::Database,
                Regex::new(r"(?i)(?:db|database|repo|repository|repositories|model|models|store|prisma)").unwrap(),
            ),
            (
                SideEffectCategory::Auth,
                Regex::new(r"(?i)(?:auth|login|session|permission|rbac|acl|guard)").unwrap(),
            ),
            (
                SideEffectCategory::SchemaMigration,
                Regex::new(r"(?i)(?:migration|migrations|schema\.prisma|\.sql$)").unwrap(),
            ),
            (
                SideEffectCategory::MoneyBilling,
                Regex::new(r"(?i)(?:billing|payment|payments|ledger|transfer|wallet|invoice|checkout)").unwrap(),
            ),
        ]
    });

    let mut found = BTreeSet::new();
    for idx in code_set.matches(content).into_iter() {
        found.insert(SideEffectCategory::ALL[idx]);
    }
    for (cat, re) in path_hints {
        if re.is_match(&norm) {
            found.insert(*cat);
        }
    }
    found.into_iter().collect()
}

// --- Path Alias & Workspace Package Resolution ---

#[derive(Debug, Clone)]
pub struct PathAliasRule {
    pub prefix: String,
    pub has_wildcard: bool,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PathAliasConfig {
    pub base_url: Option<String>,
    pub rules: Vec<PathAliasRule>,
    pub workspace_packages: HashMap<String, String>,
}

fn posix_dirname(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => p[..idx].to_string(),
        None => ".".to_string(),
    }
}

fn posix_normalize(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = stack.last() {
                if *last != ".." {
                    stack.pop();
                    continue;
                }
            }
            stack.push("..");
        } else {
            stack.push(seg);
        }
    }
    stack.join("/")
}

fn posix_join(a: &str, b: &str) -> String {
    if a.is_empty() || a == "." {
        posix_normalize(b)
    } else {
        posix_normalize(&format!("{a}/{b}"))
    }
}

fn strip_jsonc_comments(raw: &str) -> String {
    // Strip // and /* */ comments outside JSON string literals + trailing commas before } or ]
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else {
            out.push(b as char);
            i += 1;
        }
    }

    static TRAILING_COMMA_RE: OnceLock<Regex> = OnceLock::new();
    let tc_re = TRAILING_COMMA_RE.get_or_init(|| Regex::new(r",(\s*[}\]])").unwrap());
    tc_re.replace_all(&out, "$1").into_owned()
}

fn resolve_candidate_path(raw_candidate: &str, all_files_set: &BTreeSet<String>) -> Option<String> {
    let raw = normalize_path(&posix_normalize(raw_candidate));
    static JS_EXT_RE: OnceLock<Regex> = OnceLock::new();
    let ext_re = JS_EXT_RE.get_or_init(|| Regex::new(r"\.(?:[cm]?js|jsx)$").unwrap());
    let base_no_ext = ext_re.replace(&raw, "");

    let candidates = [
        raw.clone(),
        format!("{raw}.ts"),
        format!("{raw}.tsx"),
        format!("{raw}.mts"),
        format!("{raw}.cts"),
        format!("{raw}.js"),
        format!("{raw}.jsx"),
        format!("{raw}.mjs"),
        format!("{raw}.cjs"),
        format!("{raw}.py"),
        format!("{base_no_ext}.ts"),
        format!("{base_no_ext}.tsx"),
        format!("{base_no_ext}.mts"),
        format!("{base_no_ext}.cts"),
        format!("{base_no_ext}.js"),
        format!("{base_no_ext}.jsx"),
        format!("{raw}/index.ts"),
        format!("{raw}/index.tsx"),
        format!("{raw}/index.mts"),
        format!("{raw}/index.js"),
        format!("{raw}/index.mjs"),
        format!("{base_no_ext}/index.ts"),
        format!("{base_no_ext}/index.tsx"),
        format!("{base_no_ext}/index.js"),
        format!("{raw}/__init__.py"),
    ];

    for c in candidates {
        let clean = normalize_path(&c);
        if all_files_set.contains(&clean) {
            return Some(clean);
        }
    }
    None
}

pub fn load_path_aliases(repo_root: &Path, all_files_set: &BTreeSet<String>) -> PathAliasConfig {
    let mut rules = Vec::new();
    let mut resolved_base_url = None;
    let mut workspace_packages = HashMap::new();

    // 1. Discover workspace sub-packages
    for rel in all_files_set {
        if rel != "package.json" && rel.ends_with("/package.json") {
            let pkg_dir = posix_dirname(rel);
            if let Ok(raw) = fs::read_to_string(repo_root.join(rel)) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(name) = val.get("name").and_then(|n| n.as_str()) {
                        let entry_hint = val
                            .get("source")
                            .or_else(|| val.get("module"))
                            .or_else(|| val.get("main"))
                            .and_then(|v| v.as_str());
                        let target_base = if let Some(hint) = entry_hint {
                            normalize_path(&posix_join(&pkg_dir, hint))
                        } else if repo_root.join(&pkg_dir).join("src").exists() {
                            format!("{pkg_dir}/src")
                        } else {
                            pkg_dir
                        };
                        workspace_packages.insert(name.to_string(), target_base);
                    }
                }
            }
        }
    }

    // 2. Parse tsconfig.json / tsconfig.base.json / jsconfig.json
    fn read_ts_opts(
        abs_path: &Path,
        depth: usize,
    ) -> Option<(Option<String>, serde_json::Map<String, serde_json::Value>, std::path::PathBuf)>
    {
        if depth > 4 || !abs_path.exists() {
            return None;
        }
        let raw = fs::read_to_string(abs_path).ok()?;
        let clean = strip_jsonc_comments(&raw);
        let val: serde_json::Value = serde_json::from_str(&clean).ok()?;
        let cfg_dir = abs_path.parent()?.to_path_buf();

        let mut parent_base = None;
        let mut merged_paths = serde_json::Map::new();
        let mut base_cfg_dir = cfg_dir.clone();

        if let Some(ext) = val.get("extends").and_then(|e| e.as_str()) {
            if ext.starts_with('.') {
                let ext_file = if ext.ends_with(".json") {
                    ext.to_string()
                } else {
                    format!("{ext}.json")
                };
                if let Some((pb, pp, pdir)) = read_ts_opts(&cfg_dir.join(ext_file), depth + 1) {
                    parent_base = pb;
                    merged_paths = pp;
                    base_cfg_dir = pdir;
                }
            }
        }

        let co = val.get("compilerOptions");
        let own_base = co
            .and_then(|c| c.get("baseUrl"))
            .and_then(|b| b.as_str())
            .map(|s| s.to_string());
        if own_base.is_some() {
            base_cfg_dir = cfg_dir;
        }
        if let Some(own_paths) = co.and_then(|c| c.get("paths")).and_then(|p| p.as_object()) {
            for (k, v) in own_paths {
                merged_paths.insert(k.clone(), v.clone());
            }
        }

        Some((own_base.or(parent_base), merged_paths, base_cfg_dir))
    }

    for cfg_name in ["tsconfig.json", "tsconfig.base.json", "jsconfig.json"] {
        let abs = repo_root.join(cfg_name);
        let Some((base_opt, paths_map, cfg_dir)) = read_ts_opts(&abs, 0) else {
            continue;
        };

        let base_dir_abs = if let Some(ref b) = base_opt {
            cfg_dir.join(b)
        } else {
            cfg_dir.clone()
        };
        let base_dir_rel = base_dir_abs
            .strip_prefix(repo_root)
            .ok()
            .map(|p| normalize_path(&p.to_string_lossy()))
            .unwrap_or_default();

        if base_opt.is_some() {
            resolved_base_url = Some(if base_dir_rel == "." {
                String::new()
            } else {
                base_dir_rel.clone()
            });
        }

        for (pattern, targets_val) in paths_map {
            let Some(arr) = targets_val.as_array() else {
                continue;
            };
            let has_wildcard = pattern.contains('*');
            let prefix = if let Some(idx) = pattern.find('*') {
                pattern[..idx].to_string()
            } else {
                pattern.clone()
            };
            let targets: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|t| {
                    if !base_dir_rel.is_empty() && base_dir_rel != "." {
                        normalize_path(&posix_join(&base_dir_rel, t))
                    } else {
                        normalize_path(&posix_normalize(t))
                    }
                })
                .collect();
            if !targets.is_empty() {
                rules.push(PathAliasRule {
                    prefix,
                    has_wildcard,
                    targets,
                });
            }
        }
        break;
    }

    PathAliasConfig {
        base_url: resolved_base_url,
        rules,
        workspace_packages,
    }
}

pub fn resolve_import_specifier(
    from_file: &str,
    specifier: &str,
    all_files_set: &BTreeSet<String>,
    aliases: Option<&PathAliasConfig>,
) -> Option<String> {
    if specifier.is_empty() {
        return None;
    }

    if specifier.starts_with('.') {
        let from_dir = posix_dirname(&normalize_path(from_file));
        let joined = posix_join(&from_dir, specifier);
        return resolve_candidate_path(&joined, all_files_set);
    }

    if let Some(al) = aliases {
        for rule in &al.rules {
            if rule.has_wildcard && specifier.starts_with(&rule.prefix) {
                let rest = &specifier[rule.prefix.len()..];
                for tpl in &rule.targets {
                    let filled = tpl.replacen('*', rest, 1);
                    if let Some(hit) = resolve_candidate_path(&filled, all_files_set) {
                        return Some(hit);
                    }
                }
            } else if !rule.has_wildcard && specifier == rule.prefix {
                for tpl in &rule.targets {
                    if let Some(hit) = resolve_candidate_path(tpl, all_files_set) {
                        return Some(hit);
                    }
                }
            }
        }

        for (pkg_name, pkg_base) in &al.workspace_packages {
            if specifier == pkg_name {
                if let Some(hit) = resolve_candidate_path(pkg_base, all_files_set)
                    .or_else(|| resolve_candidate_path(&format!("{pkg_base}/src"), all_files_set))
                {
                    return Some(hit);
                }
            } else if let Some(sub) = specifier.strip_prefix(&format!("{pkg_name}/")) {
                let pkg_root = pkg_base.strip_suffix("/src").unwrap_or(pkg_base);
                if let Some(hit) =
                    resolve_candidate_path(&posix_join(pkg_base, sub), all_files_set).or_else(
                        || resolve_candidate_path(&posix_join(pkg_root, sub), all_files_set),
                    )
                {
                    return Some(hit);
                }
            }
        }

        if let Some(ref base_url) = al.base_url {
            let cand = if base_url.is_empty() {
                specifier.to_string()
            } else {
                posix_join(base_url, specifier)
            };
            if let Some(hit) = resolve_candidate_path(&cand, all_files_set) {
                return Some(hit);
            }
        }
    }

    if let Some(sub) = specifier
        .strip_prefix("@/")
        .or_else(|| specifier.strip_prefix("~/"))
    {
        return resolve_candidate_path(&format!("src/{sub}"), all_files_set)
            .or_else(|| resolve_candidate_path(&format!("app/{sub}"), all_files_set))
            .or_else(|| resolve_candidate_path(sub, all_files_set));
    }

    None
}

// --- Native Tree-sitter Parsers ---

pub fn create_parser_for_file(file_path: &str) -> Option<Parser> {
    let lower = file_path.to_ascii_lowercase();
    let mut parser = Parser::new();
    let lang = if lower.ends_with(".tsx") {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else if lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else if lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        tree_sitter_javascript::LANGUAGE.into()
    } else if lower.ends_with(".py") {
        tree_sitter_python::LANGUAGE.into()
    } else if lower.ends_with(".go") {
        tree_sitter_go::LANGUAGE.into()
    } else if lower.ends_with(".rs") {
        tree_sitter_rust::LANGUAGE.into()
    } else {
        return None;
    };
    parser.set_language(&lang).ok()?;
    Some(parser)
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn unquote_str(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn format_signature(
    name: &str,
    params: &[ParamInfo],
    return_type: Option<&str>,
    is_async: bool,
) -> String {
    let p_str = params
        .iter()
        .map(|p| {
            format!(
                "{}{}: {}",
                p.name,
                if p.optional { "?" } else { "" },
                p.param_type
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let ret = return_type
        .filter(|r| !r.is_empty())
        .map(|r| format!(": {r}"))
        .unwrap_or_default();
    format!(
        "{}{}({p_str}){ret}",
        if is_async { "async " } else { "" },
        name
    )
}

// --- Tree-sitter Function Span Extraction (TS, JS, Python, Go, Rust) ---

pub fn extract_function_spans(file_path: &str, content: &str) -> Vec<FunctionSpan> {
    let Some(mut parser) = create_parser_for_file(file_path) else {
        return Vec::new();
    };
    let Some(tree) = parser.parse(content, None) else {
        return Vec::new();
    };
    let src = content.as_bytes();
    let lang = detect_language(file_path);
    let mut spans = Vec::new();

    fn walk_spans(node: Node<'_>, src: &[u8], lang: Language, spans: &mut Vec<FunctionSpan>) {
        let kind = node.kind();
        match lang {
            Language::Typescript | Language::Javascript => {
                if kind == "function_declaration" || kind == "method_definition" {
                    let name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string())
                        .unwrap_or_else(|| "<anonymous>".to_string());
                    let parent_is_export = node
                        .parent()
                        .is_some_and(|p| p.kind() == "export_statement");
                    let span_node = if parent_is_export {
                        node.parent().unwrap_or(node)
                    } else {
                        node
                    };
                    spans.push(FunctionSpan {
                        name,
                        start_line: span_node.start_position().row + 1,
                        end_line: span_node.end_position().row + 1,
                        text: node_text(span_node, src).to_string(),
                        exported: parent_is_export || kind == "method_definition",
                    });
                } else if kind == "lexical_declaration" || kind == "variable_declaration" {
                    let parent_is_export = node
                        .parent()
                        .is_some_and(|p| p.kind() == "export_statement");
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "variable_declarator" {
                            if let Some(val) = child.child_by_field_name("value") {
                                if val.kind() == "arrow_function"
                                    || val.kind() == "function_expression"
                                {
                                    let name = child
                                        .child_by_field_name("name")
                                        .map(|n| node_text(n, src).to_string())
                                        .unwrap_or_else(|| "<arrow>".to_string());
                                    let span_node = if parent_is_export {
                                        node.parent().unwrap_or(node)
                                    } else {
                                        node
                                    };
                                    spans.push(FunctionSpan {
                                        name,
                                        start_line: span_node.start_position().row + 1,
                                        end_line: span_node.end_position().row + 1,
                                        text: node_text(span_node, src).to_string(),
                                        exported: parent_is_export,
                                    });
                                }
                            }
                        }
                    }
                } else if kind == "call_expression" {
                    if let Some(func) = node.child_by_field_name("function") {
                        if func.kind() == "member_expression" {
                            if let Some(prop) = func.child_by_field_name("property") {
                                let m = node_text(prop, src);
                                if matches!(
                                    m,
                                    "get" | "post" | "put" | "patch" | "delete" | "all" | "use"
                                ) {
                                    let args_txt = node
                                        .child_by_field_name("arguments")
                                        .and_then(|a| a.named_child(0))
                                        .map(|a| node_text(a, src))
                                        .unwrap_or("route");
                                    spans.push(FunctionSpan {
                                        name: format!("{}({args_txt})", node_text(func, src)),
                                        start_line: node.start_position().row + 1,
                                        end_line: node.end_position().row + 1,
                                        text: node_text(node, src).to_string(),
                                        exported: true,
                                    });
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            Language::Python => {
                if kind == "function_definition" {
                    let name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string())
                        .unwrap_or_else(|| "<def>".to_string());
                    let exported = node.start_position().column == 0 && !name.starts_with('_');
                    spans.push(FunctionSpan {
                        name,
                        start_line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        text: node_text(node, src).to_string(),
                        exported,
                    });
                }
            }
            Language::Go => {
                if kind == "function_declaration" || kind == "method_declaration" {
                    let name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string())
                        .unwrap_or_else(|| "<func>".to_string());
                    let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                    spans.push(FunctionSpan {
                        name,
                        start_line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        text: node_text(node, src).to_string(),
                        exported,
                    });
                }
            }
            Language::Rust if kind == "function_item" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).to_string())
                    .unwrap_or_else(|| "<fn>".to_string());
                let exported = node_text(node, src).trim_start().starts_with("pub");
                spans.push(FunctionSpan {
                    name,
                    start_line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    text: node_text(node, src).to_string(),
                    exported,
                });
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_spans(child, src, lang, spans);
        }
    }

    walk_spans(tree.root_node(), src, lang, &mut spans);
    spans
}

// --- Per-Language Tree-sitter Structural Analysis ---

fn parse_ts_params(params_node: Option<Node<'_>>, src: &[u8]) -> Vec<ParamInfo> {
    let Some(pnode) = params_node else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = pnode.walk();
    for child in pnode.named_children(&mut cursor) {
        let kind = child.kind();
        if !matches!(
            kind,
            "required_parameter"
                | "optional_parameter"
                | "identifier"
                | "assignment_pattern"
                | "rest_parameter"
        ) {
            continue;
        }
        let raw_txt = collapse_ws(node_text(child, src));
        let has_default = child.child_by_field_name("value").is_some() || raw_txt.contains('=');
        let is_opt = kind == "optional_parameter" || has_default || raw_txt.contains("?:");
        let name = child
            .child_by_field_name("pattern")
            .or_else(|| child.child_by_field_name("left"))
            .map(|n| collapse_ws(node_text(n, src)))
            .unwrap_or_else(|| {
                if kind == "identifier" {
                    raw_txt.clone()
                } else {
                    raw_txt
                        .split([':', '?', '='])
                        .next()
                        .unwrap_or(&raw_txt)
                        .trim()
                        .to_string()
                }
            });
        let param_type = child
            .child_by_field_name("type")
            .map(|t| {
                collapse_ws(node_text(t, src).trim_start_matches(':').trim())
            })
            .unwrap_or_else(|| "unknown".to_string());
        out.push(ParamInfo {
            name,
            param_type,
            optional: is_opt,
            has_default,
        });
    }
    out
}

fn extract_ts_return_type(node: Node<'_>, src: &[u8]) -> Option<String> {
    node.child_by_field_name("return_type")
        .map(|rt| collapse_ws(node_text(rt, src).trim_start_matches(':').trim()))
        .filter(|s| !s.is_empty())
}

fn analyze_ts_js(
    file_path: &str,
    content: &str,
    all_files_set: &BTreeSet<String>,
    aliases: Option<&PathAliasConfig>,
) -> (Vec<ImportInfo>, Vec<SymbolInfo>) {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let Some(mut parser) = create_parser_for_file(file_path) else {
        return (imports, symbols);
    };
    let Some(tree) = parser.parse(content, None) else {
        return (imports, symbols);
    };
    let src = content.as_bytes();

    #[allow(clippy::too_many_arguments)]
    fn visit(
        node: Node<'_>,
        src: &[u8],
        file_path: &str,
        all_files_set: &BTreeSet<String>,
        aliases: Option<&PathAliasConfig>,
        imports: &mut Vec<ImportInfo>,
        symbols: &mut Vec<SymbolInfo>,
        is_exported_ctx: bool,
    ) {
        let kind = node.kind();

        if kind == "import_statement" {
            if let Some(source_node) = node.child_by_field_name("source") {
                let spec = unquote_str(node_text(source_node, src));
                let full_txt = node_text(node, src);
                let is_type_only = full_txt.starts_with("import type ");
                let mut named = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "import_clause" {
                        let mut ic = ch.walk();
                        for sub in ch.named_children(&mut ic) {
                            if sub.kind() == "identifier" {
                                named.push(node_text(sub, src).to_string());
                            } else if sub.kind() == "named_imports" {
                                let mut nc = sub.walk();
                                for spec_n in sub.named_children(&mut nc) {
                                    if spec_n.kind() == "import_specifier" {
                                        let alias_or_name = spec_n
                                            .child_by_field_name("alias")
                                            .or_else(|| spec_n.child_by_field_name("name"))
                                            .map(|n| node_text(n, src).to_string());
                                        if let Some(nm) = alias_or_name {
                                            named.push(nm);
                                        }
                                    }
                                }
                            } else if sub.kind() == "namespace_import" {
                                named.push(collapse_ws(node_text(sub, src)));
                            }
                        }
                    }
                }
                imports.push(ImportInfo {
                    resolved_path: resolve_import_specifier(
                        file_path,
                        &spec,
                        all_files_set,
                        aliases,
                    ),
                    specifier: spec,
                    line: node.start_position().row + 1,
                    named_imports: named,
                    is_type_only,
                });
            }
            return;
        }

        if kind == "export_statement" {
            let full_txt = node_text(node, src);
            let stmt_type_only = full_txt.starts_with("export type ");
            if let Some(source_node) = node.child_by_field_name("source") {
                let spec = unquote_str(node_text(source_node, src));
                let mut named_exports = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "export_clause" {
                        let mut ec = ch.walk();
                        for el in ch.named_children(&mut ec) {
                            if el.kind() == "export_specifier" {
                                let el_txt = collapse_ws(node_text(el, src));
                                let el_type_only = el_txt.starts_with("type ");
                                let exported_name = el
                                    .child_by_field_name("alias")
                                    .or_else(|| el.child_by_field_name("name"))
                                    .map(|n| node_text(n, src).to_string())
                                    .unwrap_or_default();
                                if !exported_name.is_empty() {
                                    named_exports.push(exported_name.clone());
                                    if !stmt_type_only && !el_type_only {
                                        symbols.push(SymbolInfo {
                                            name: exported_name,
                                            kind: "const".to_string(),
                                            exported: true,
                                            signature: format!(
                                                "export {{ {el_txt} }} from \"{spec}\""
                                            ),
                                            params: Vec::new(),
                                            interface_members: None,
                                            return_type: None,
                                            line: el.start_position().row + 1,
                                            end_line: el.end_position().row + 1,
                                            is_async: false,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                if named_exports.is_empty() {
                    named_exports.push("*".to_string());
                }
                imports.push(ImportInfo {
                    resolved_path: resolve_import_specifier(
                        file_path,
                        &spec,
                        all_files_set,
                        aliases,
                    ),
                    specifier: spec,
                    line: node.start_position().row + 1,
                    named_imports: named_exports,
                    is_type_only: stmt_type_only,
                });
                return;
            }

            if let Some(decl) = node.child_by_field_name("declaration") {
                visit(
                    decl,
                    src,
                    file_path,
                    all_files_set,
                    aliases,
                    imports,
                    symbols,
                    true,
                );
                return;
            }
        }

        if kind == "function_declaration" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).to_string();
                let is_async = node_text(node, src).trim_start().starts_with("async ");
                let params = parse_ts_params(node.child_by_field_name("parameters"), src);
                let return_type = extract_ts_return_type(node, src);
                let sig = format_signature(&name, &params, return_type.as_deref(), is_async);
                symbols.push(SymbolInfo {
                    name,
                    kind: "function".to_string(),
                    exported: is_exported_ctx,
                    signature: sig,
                    params,
                    interface_members: None,
                    return_type,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async,
                });
            }
        } else if kind == "lexical_declaration" || kind == "variable_declaration" {
            let mut c = node.walk();
            for decl in node.named_children(&mut c) {
                if decl.kind() != "variable_declarator" {
                    continue;
                }
                let Some(name_node) = decl.child_by_field_name("name") else {
                    continue;
                };
                if name_node.kind() != "identifier" {
                    continue;
                }
                let name = node_text(name_node, src).to_string();
                if let Some(val) = decl.child_by_field_name("value") {
                    if val.kind() == "arrow_function" || val.kind() == "function_expression" {
                        let is_async = node_text(val, src).trim_start().starts_with("async");
                        let params = if let Some(single) = val.child_by_field_name("parameter") {
                            vec![ParamInfo {
                                name: node_text(single, src).to_string(),
                                param_type: "unknown".to_string(),
                                optional: false,
                                has_default: false,
                            }]
                        } else {
                            parse_ts_params(val.child_by_field_name("parameters"), src)
                        };
                        let return_type = extract_ts_return_type(val, src);
                        let sig =
                            format_signature(&name, &params, return_type.as_deref(), is_async);
                        symbols.push(SymbolInfo {
                            name,
                            kind: "function".to_string(),
                            exported: is_exported_ctx,
                            signature: sig,
                            params,
                            interface_members: None,
                            return_type,
                            line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                            is_async,
                        });
                        continue;
                    }
                }
                if is_exported_ctx {
                    let type_txt = decl
                        .child_by_field_name("type")
                        .map(|t| collapse_ws(node_text(t, src).trim_start_matches(':').trim()))
                        .unwrap_or_else(|| "const".to_string());
                    symbols.push(SymbolInfo {
                        signature: format!("const {name}: {type_txt}"),
                        name,
                        kind: "const".to_string(),
                        exported: true,
                        params: Vec::new(),
                        interface_members: None,
                        return_type: Some(type_txt),
                        line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        is_async: false,
                    });
                }
            }
        } else if kind == "class_declaration" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let class_name = node_text(name_node, src).to_string();
                symbols.push(SymbolInfo {
                    signature: format!("class {class_name}"),
                    name: class_name.clone(),
                    kind: "class".to_string(),
                    exported: is_exported_ctx,
                    params: Vec::new(),
                    interface_members: None,
                    return_type: None,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async: false,
                });
                if let Some(body) = node.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if member.kind() == "method_definition" {
                            let m_txt = node_text(member, src).trim_start();
                            if m_txt.starts_with("private ") {
                                continue;
                            }
                            if let Some(m_name_node) = member.child_by_field_name("name") {
                                let m_name = node_text(m_name_node, src);
                                let qualified = format!("{class_name}.{m_name}");
                                let is_async = m_txt.contains("async ");
                                let params =
                                    parse_ts_params(member.child_by_field_name("parameters"), src);
                                let return_type = extract_ts_return_type(member, src);
                                let sig = format_signature(
                                    &qualified,
                                    &params,
                                    return_type.as_deref(),
                                    is_async,
                                );
                                symbols.push(SymbolInfo {
                                    name: qualified,
                                    kind: "method".to_string(),
                                    exported: is_exported_ctx,
                                    signature: sig,
                                    params,
                                    interface_members: None,
                                    return_type,
                                    line: member.start_position().row + 1,
                                    end_line: member.end_position().row + 1,
                                    is_async,
                                });
                            }
                        }
                    }
                }
            }
        } else if kind == "interface_declaration" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).to_string();
                let mut members_info = Vec::new();
                let mut raw_members = Vec::new();
                if let Some(body) = node.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for m in body.named_children(&mut bc) {
                        let m_kind = m.kind();
                        let cleaned = collapse_ws(node_text(m, src))
                            .trim_end_matches([';', ','])
                            .to_string();
                        if !cleaned.is_empty() {
                            raw_members.push(cleaned.clone());
                        }
                        if m_kind == "property_signature" {
                            if let Some(mn) = m.child_by_field_name("name") {
                                let m_name = node_text(mn, src).to_string();
                                let optional = cleaned.contains(&format!("{m_name}?:"))
                                    || cleaned.contains(&format!("{m_name} ?:"));
                                let m_type = m
                                    .child_by_field_name("type")
                                    .map(|t| {
                                        collapse_ws(node_text(t, src).trim_start_matches(':').trim())
                                    })
                                    .unwrap_or_else(|| "unknown".to_string());
                                members_info.push(InterfaceMemberInfo {
                                    name: m_name,
                                    member_type: m_type,
                                    optional,
                                });
                            }
                        } else if m_kind == "method_signature" {
                            if let Some(mn) = m.child_by_field_name("name") {
                                let m_name = node_text(mn, src).to_string();
                                let optional = cleaned.contains(&format!("{m_name}?("));
                                let m_params =
                                    parse_ts_params(m.child_by_field_name("parameters"), src);
                                let m_ret = extract_ts_return_type(m, src)
                                    .unwrap_or_else(|| "unknown".to_string());
                                let p_fmt = m_params
                                    .iter()
                                    .map(|p| {
                                        format!(
                                            "{}{}: {}",
                                            p.name,
                                            if p.optional { "?" } else { "" },
                                            p.param_type
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                members_info.push(InterfaceMemberInfo {
                                    name: m_name,
                                    member_type: format!("({p_fmt}) => {m_ret}"),
                                    optional,
                                });
                            }
                        }
                    }
                }
                raw_members.sort();
                symbols.push(SymbolInfo {
                    signature: format!("interface {name} {{ {} }}", raw_members.join("; ")),
                    name,
                    kind: "interface".to_string(),
                    exported: is_exported_ctx,
                    params: Vec::new(),
                    interface_members: Some(members_info),
                    return_type: None,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async: false,
                });
            }
        } else if kind == "type_alias_declaration" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).to_string();
                let val_txt = node
                    .child_by_field_name("value")
                    .map(|v| collapse_ws(node_text(v, src)))
                    .unwrap_or_default();
                symbols.push(SymbolInfo {
                    signature: format!("type {name} = {val_txt}"),
                    name,
                    kind: "type".to_string(),
                    exported: is_exported_ctx,
                    params: Vec::new(),
                    interface_members: None,
                    return_type: None,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async: false,
                });
            }
        } else if kind == "call_expression" {
            if let Some(func) = node.child_by_field_name("function") {
                let fn_txt = node_text(func, src);
                if fn_txt == "require" {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        if args.named_child_count() == 1 {
                            if let Some(arg0) = args.named_child(0) {
                                if arg0.kind() == "string" {
                                    let spec = unquote_str(node_text(arg0, src));
                                    imports.push(ImportInfo {
                                        resolved_path: resolve_import_specifier(
                                            file_path,
                                            &spec,
                                            all_files_set,
                                            aliases,
                                        ),
                                        specifier: spec,
                                        line: node.start_position().row + 1,
                                        named_imports: Vec::new(),
                                        is_type_only: false,
                                    });
                                }
                            }
                        }
                    }
                } else if func.kind() == "member_expression" {
                    if let Some(prop) = func.child_by_field_name("property") {
                        let method_lower = node_text(prop, src).to_ascii_lowercase();
                        if matches!(
                            method_lower.as_str(),
                            "get" | "post" | "put" | "patch" | "delete"
                        ) {
                            if let Some(args) = node.child_by_field_name("arguments") {
                                if args.named_child_count() >= 2 {
                                    if let Some(arg0) = args.named_child(0) {
                                        if arg0.kind() == "string" {
                                            let route_path = unquote_str(node_text(arg0, src));
                                            let route_name = format!(
                                                "{} {route_path}",
                                                method_lower.to_ascii_uppercase()
                                            );
                                            symbols.push(SymbolInfo {
                                                signature: route_name.clone(),
                                                name: route_name,
                                                kind: "route".to_string(),
                                                exported: true,
                                                params: Vec::new(),
                                                interface_members: None,
                                                return_type: None,
                                                line: node.start_position().row + 1,
                                                end_line: node.end_position().row + 1,
                                                is_async: false,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            visit(
                child,
                src,
                file_path,
                all_files_set,
                aliases,
                imports,
                symbols,
                false,
            );
        }
    }

    visit(
        tree.root_node(),
        src,
        file_path,
        all_files_set,
        aliases,
        &mut imports,
        &mut symbols,
        false,
    );
    (imports, symbols)
}

fn analyze_python(
    file_path: &str,
    content: &str,
    all_files_set: &BTreeSet<String>,
) -> (Vec<ImportInfo>, Vec<SymbolInfo>) {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let Some(mut parser) = create_parser_for_file(file_path) else {
        return (imports, symbols);
    };
    let Some(tree) = parser.parse(content, None) else {
        return (imports, symbols);
    };
    let src = content.as_bytes();

    fn resolve_py_mod(
        file_path: &str,
        mod_name: &str,
        all_files_set: &BTreeSet<String>,
    ) -> Option<String> {
        let rel_spec = if mod_name.starts_with('.') {
            let dots = mod_name.chars().take_while(|c| *c == '.').count();
            let rest = mod_name[dots..].replace('.', "/");
            let up = if dots <= 1 {
                "./".to_string()
            } else {
                "../".repeat(dots - 1)
            };
            format!("{up}{rest}")
        } else {
            format!("./{}", mod_name.replace('.', "/"))
        };
        resolve_import_specifier(file_path, &rel_spec, all_files_set, None).or_else(|| {
            let top = format!("{}.py", mod_name.replace('.', "/"));
            if all_files_set.contains(&top) {
                Some(top)
            } else {
                None
            }
        })
    }

    fn visit(
        node: Node<'_>,
        src: &[u8],
        file_path: &str,
        all_files_set: &BTreeSet<String>,
        imports: &mut Vec<ImportInfo>,
        symbols: &mut Vec<SymbolInfo>,
    ) {
        let kind = node.kind();
        if kind == "import_from_statement" {
            if let Some(mnode) = node.child_by_field_name("module_name") {
                let mod_name = node_text(mnode, src).trim().to_string();
                let mut named = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.id() != mnode.id()
                        && (ch.kind() == "dotted_name" || ch.kind() == "aliased_import")
                    {
                        let n = ch
                            .child_by_field_name("name")
                            .map(|x| node_text(x, src))
                            .unwrap_or_else(|| node_text(ch, src));
                        named.push(n.trim().to_string());
                    }
                }
                imports.push(ImportInfo {
                    resolved_path: resolve_py_mod(file_path, &mod_name, all_files_set),
                    specifier: mod_name,
                    line: node.start_position().row + 1,
                    named_imports: named,
                    is_type_only: false,
                });
            }
            return;
        } else if kind == "import_statement" {
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if ch.kind() == "dotted_name" || ch.kind() == "aliased_import" {
                    let mod_name = ch
                        .child_by_field_name("name")
                        .map(|x| node_text(x, src))
                        .unwrap_or_else(|| node_text(ch, src))
                        .trim()
                        .to_string();
                    imports.push(ImportInfo {
                        resolved_path: resolve_py_mod(file_path, &mod_name, all_files_set),
                        specifier: mod_name,
                        line: node.start_position().row + 1,
                        named_imports: Vec::new(),
                        is_type_only: false,
                    });
                }
            }
            return;
        } else if kind == "function_definition" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).to_string();
                let indent = node.start_position().column;
                let is_async = node_text(node, src).trim_start().starts_with("async ");
                let return_type = node
                    .child_by_field_name("return_type")
                    .map(|rt| collapse_ws(node_text(rt, src)));
                let mut params = Vec::new();
                if let Some(pnode) = node.child_by_field_name("parameters") {
                    let mut pc = pnode.walk();
                    for p in pnode.named_children(&mut pc) {
                        let p_txt = collapse_ws(node_text(p, src));
                        if p_txt == "self" || p_txt == "cls" {
                            continue;
                        }
                        let has_default = p_txt.contains('=');
                        let no_def = p_txt.split('=').next().unwrap_or(&p_txt).trim();
                        let mut parts = no_def.splitn(2, ':');
                        let p_name = parts.next().unwrap_or(no_def).trim().to_string();
                        let p_type = parts
                            .next()
                            .map(|t| t.trim().to_string())
                            .unwrap_or_else(|| "Any".to_string());
                        params.push(ParamInfo {
                            name: p_name,
                            param_type: p_type,
                            optional: has_default,
                            has_default,
                        });
                    }
                }
                let sig = format_signature(&name, &params, return_type.as_deref(), is_async);
                symbols.push(SymbolInfo {
                    kind: if indent == 0 { "function" } else { "method" }.to_string(),
                    exported: indent == 0 && !name.starts_with('_'),
                    name,
                    signature: sig,
                    params,
                    interface_members: None,
                    return_type,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async,
                });
            }
        }

        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            visit(ch, src, file_path, all_files_set, imports, symbols);
        }
    }

    visit(
        tree.root_node(),
        src,
        file_path,
        all_files_set,
        &mut imports,
        &mut symbols,
    );
    (imports, symbols)
}

fn analyze_go(
    file_path: &str,
    content: &str,
    all_files_set: &BTreeSet<String>,
) -> (Vec<ImportInfo>, Vec<SymbolInfo>) {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let Some(mut parser) = create_parser_for_file(file_path) else {
        return (imports, symbols);
    };
    let Some(tree) = parser.parse(content, None) else {
        return (imports, symbols);
    };
    let src = content.as_bytes();

    fn visit(
        node: Node<'_>,
        src: &[u8],
        all_files_set: &BTreeSet<String>,
        imports: &mut Vec<ImportInfo>,
        symbols: &mut Vec<SymbolInfo>,
    ) {
        let kind = node.kind();
        if kind == "import_spec" {
            if let Some(pnode) = node.child_by_field_name("path") {
                let spec = unquote_str(node_text(pnode, src));
                let suffix = format!("/{spec}.go");
                let prefix = format!("{spec}/");
                let resolved = all_files_set
                    .iter()
                    .find(|f| f.ends_with(&suffix) || f.starts_with(&prefix))
                    .cloned();
                imports.push(ImportInfo {
                    specifier: spec,
                    resolved_path: resolved,
                    line: node.start_position().row + 1,
                    named_imports: Vec::new(),
                    is_type_only: false,
                });
            }
            return;
        } else if kind == "function_declaration" || kind == "method_declaration" {
            if let Some(name_node) = node.child_by_field_name("name") {
                let name = node_text(name_node, src).to_string();
                let exported = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                let return_type = node
                    .child_by_field_name("result")
                    .map(|r| collapse_ws(node_text(r, src)));
                let mut params = Vec::new();
                if let Some(pnode) = node.child_by_field_name("parameters") {
                    let mut pc = pnode.walk();
                    for pd in pnode.named_children(&mut pc) {
                        if pd.kind() == "parameter_declaration" {
                            let p_type = pd
                                .child_by_field_name("type")
                                .map(|t| collapse_ws(node_text(t, src)))
                                .unwrap_or_else(|| "any".to_string());
                            let mut names = Vec::new();
                            let mut dc = pd.walk();
                            for sub in pd.named_children(&mut dc) {
                                if sub.kind() == "identifier" {
                                    names.push(node_text(sub, src).to_string());
                                }
                            }
                            if names.is_empty() {
                                params.push(ParamInfo {
                                    name: "_".to_string(),
                                    param_type: p_type,
                                    optional: false,
                                    has_default: false,
                                });
                            } else {
                                for n in names {
                                    params.push(ParamInfo {
                                        name: n,
                                        param_type: p_type.clone(),
                                        optional: false,
                                        has_default: false,
                                    });
                                }
                            }
                        }
                    }
                }
                let sig = format_signature(&name, &params, return_type.as_deref(), false);
                symbols.push(SymbolInfo {
                    name,
                    kind: "function".to_string(),
                    exported,
                    signature: sig,
                    params,
                    interface_members: None,
                    return_type,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async: false,
                });
            }
        }

        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            visit(ch, src, all_files_set, imports, symbols);
        }
    }

    visit(
        tree.root_node(),
        src,
        all_files_set,
        &mut imports,
        &mut symbols,
    );
    (imports, symbols)
}

fn analyze_rust(
    file_path: &str,
    content: &str,
    all_files_set: &BTreeSet<String>,
) -> (Vec<ImportInfo>, Vec<SymbolInfo>) {
    let mut imports = Vec::new();
    let mut symbols = Vec::new();
    let Some(mut parser) = create_parser_for_file(file_path) else {
        return (imports, symbols);
    };
    let Some(tree) = parser.parse(content, None) else {
        return (imports, symbols);
    };
    let src = content.as_bytes();
    let dir = posix_dirname(&normalize_path(file_path));

    let resolve_rust_mod = |mod_path: &str| -> Option<String> {
        let clean = if let Some(rest) = mod_path.strip_prefix("crate::") {
            format!("src/{}", rest.replace("::", "/"))
        } else if let Some(rest) = mod_path.strip_prefix("super::") {
            format!("{}/{}", posix_dirname(&dir), rest.replace("::", "/"))
        } else if let Some(rest) = mod_path.strip_prefix("self::") {
            format!("{dir}/{}", rest.replace("::", "/"))
        } else {
            mod_path.replace("::", "/")
        };
        let segs: Vec<&str> = clean.split('/').collect();
        let parent = if segs.len() > 1 {
            segs[..segs.len() - 1].join("/")
        } else {
            String::new()
        };
        for t in [&clean, &parent] {
            if t.is_empty() {
                continue;
            }
            for cand in [
                format!("{t}.rs"),
                format!("{t}/mod.rs"),
                format!("src/{t}.rs"),
                format!("src/{t}/mod.rs"),
            ] {
                let norm = normalize_path(&posix_normalize(&cand));
                if all_files_set.contains(&norm) {
                    return Some(norm);
                }
            }
        }
        None
    };

    let mut root_cursor = tree.root_node().walk();
    for node in tree.root_node().named_children(&mut root_cursor) {
        let kind = node.kind();
        let raw = node_text(node, src).trim();

        if kind == "use_declaration" {
            let body = raw
                .trim_start_matches("pub ")
                .trim_start_matches("use ")
                .trim_end_matches(';')
                .trim();
            let base = body.split('{').next().unwrap_or(body).trim().trim_end_matches("::");
            imports.push(ImportInfo {
                resolved_path: resolve_rust_mod(base),
                specifier: base.to_string(),
                line: node.start_position().row + 1,
                named_imports: vec![base.rsplit("::").next().unwrap_or(base).to_string()],
                is_type_only: false,
            });
        } else if kind == "mod_item" && node.child_by_field_name("body").is_none() {
            if let Some(nnode) = node.child_by_field_name("name") {
                let mod_name = node_text(nnode, src).to_string();
                let resolved = resolve_rust_mod(&format!("{dir}/{mod_name}"))
                    .or_else(|| resolve_rust_mod(&format!("src/{mod_name}")));
                imports.push(ImportInfo {
                    specifier: mod_name.clone(),
                    resolved_path: resolved,
                    line: node.start_position().row + 1,
                    named_imports: vec![mod_name],
                    is_type_only: false,
                });
            }
        } else if kind == "function_item" {
            if let Some(nnode) = node.child_by_field_name("name") {
                let name = node_text(nnode, src).to_string();
                let exported = raw.starts_with("pub ") || raw.starts_with("pub(");
                let is_async = raw.contains("async fn ");
                let return_type = node
                    .child_by_field_name("return_type")
                    .map(|rt| collapse_ws(node_text(rt, src).trim_start_matches("->").trim()));
                let mut params = Vec::new();
                if let Some(pnode) = node.child_by_field_name("parameters") {
                    let mut pc = pnode.walk();
                    for p in pnode.named_children(&mut pc) {
                        if p.kind() == "parameter" {
                            let p_name = p
                                .child_by_field_name("pattern")
                                .map(|pt| collapse_ws(node_text(pt, src).trim_start_matches("mut ").trim()))
                                .unwrap_or_else(|| "_".to_string());
                            let p_type = p
                                .child_by_field_name("type")
                                .map(|t| collapse_ws(node_text(t, src)))
                                .unwrap_or_else(|| "unknown".to_string());
                            let optional = p_type.starts_with("Option<");
                            params.push(ParamInfo {
                                name: p_name,
                                param_type: p_type,
                                optional,
                                has_default: false,
                            });
                        }
                    }
                }
                let sig = format_signature(&name, &params, return_type.as_deref(), is_async);
                symbols.push(SymbolInfo {
                    name,
                    kind: "function".to_string(),
                    exported,
                    signature: sig,
                    params,
                    interface_members: None,
                    return_type,
                    line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    is_async,
                });
            }
        } else if matches!(kind, "struct_item" | "enum_item" | "trait_item") {
            let exported = raw.starts_with("pub ") || raw.starts_with("pub(");
            if exported {
                if let Some(nnode) = node.child_by_field_name("name") {
                    let name = node_text(nnode, src).to_string();
                    let (sym_kind, kw) = match kind {
                        "enum_item" => ("enum", "enum"),
                        "trait_item" => ("interface", "trait"),
                        _ => ("class", "struct"),
                    };
                    symbols.push(SymbolInfo {
                        signature: format!("pub {kw} {name}"),
                        name,
                        kind: sym_kind.to_string(),
                        exported: true,
                        params: Vec::new(),
                        interface_members: None,
                        return_type: None,
                        line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        is_async: false,
                    });
                }
            }
        }
    }

    (imports, symbols)
}

pub fn analyze_file_content(
    rel_path: &str,
    content: &str,
    all_files_set: &BTreeSet<String>,
    aliases: Option<&PathAliasConfig>,
) -> FileAnalysis {
    let norm = normalize_path(rel_path);
    let language = detect_language(&norm);
    let (imports, symbols) = match language {
        Language::Typescript | Language::Javascript => {
            analyze_ts_js(&norm, content, all_files_set, aliases)
        }
        Language::Python => analyze_python(&norm, content, all_files_set),
        Language::Go => analyze_go(&norm, content, all_files_set),
        Language::Rust => analyze_rust(&norm, content, all_files_set),
        _ => (Vec::new(), Vec::new()),
    };

    FileAnalysis {
        side_effects: detect_side_effects(&norm, content),
        is_test_file: is_test_file_path(&norm),
        is_entrypoint: is_likely_entrypoint(&norm, content),
        line_count: content.split('\n').count(),
        path: norm,
        language,
        imports,
        symbols,
    }
}

/// Multi-core `rayon`-parallel repository AST & dependency analyzer.
pub fn analyze_repository_files(
    repo_root: &Path,
    rel_files: &[String],
) -> BTreeMap<String, FileAnalysis> {
    let all_files_set: BTreeSet<String> = rel_files.iter().map(|f| normalize_path(f)).collect();
    let aliases = load_path_aliases(repo_root, &all_files_set);

    let parsed: Vec<(String, FileAnalysis)> = rel_files
        .par_iter()
        .filter_map(|rel| {
            let norm = normalize_path(rel);
            let full = repo_root.join(&norm);
            let meta = fs::metadata(&full).ok()?;
            if meta.len() > 2 * 1024 * 1024 {
                return None;
            }
            let content = fs::read_to_string(&full).ok()?;
            let analysis = analyze_file_content(&norm, &content, &all_files_set, Some(&aliases));
            Some((norm, analysis))
        })
        .collect();

    parsed.into_iter().collect()
}
