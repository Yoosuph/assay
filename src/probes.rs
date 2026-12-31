use crate::types::{AdversarialProbe, FileAnalysis, Language, ParamInfo, SymbolInfo};
use std::collections::BTreeMap;

/// Generates deterministic adversarial edge-case test probes from AST-extracted exported functions & methods.
pub fn generate_deterministic_probes(
    target_files: &[String],
    repo_analyses: &BTreeMap<String, FileAnalysis>,
) -> Vec<AdversarialProbe> {
    let mut probes = Vec::new();

    for file in target_files {
        let Some(analysis) = repo_analyses.get(file) else {
            continue;
        };
        if analysis.is_test_file {
            continue;
        }

        for sym in &analysis.symbols {
            if !sym.exported || (sym.kind != "function" && sym.kind != "method") {
                continue;
            }
            if sym.params.is_empty() {
                continue;
            }

            for param in &sym.params {
                if probes.len() >= 18 {
                    return probes;
                }
                if let Some(probe) = build_param_probe(file, analysis.language, sym, param) {
                    probes.push(probe);
                }
            }
        }
    }

    probes
}

fn classify_param_kind(param: &ParamInfo) -> &'static str {
    let lower_name = param.name.to_ascii_lowercase();
    let lower_type = param.param_type.to_ascii_lowercase();

    if lower_type.contains("number")
        || lower_type.contains("int")
        || lower_type.contains("float")
        || lower_type.contains("f64")
        || lower_type.contains("f32")
        || lower_type.contains("usize")
        || lower_type.contains("i64")
        || lower_type.contains("i32")
        || lower_type.contains("decimal")
        || lower_name.contains("amount")
        || lower_name.contains("price")
        || lower_name.contains("count")
        || lower_name.contains("limit")
        || lower_name.contains("timeout")
        || lower_name.contains("rate")
        || lower_name.contains("fee")
        || lower_name.contains("total")
        || lower_name.contains("index")
    {
        return "numeric";
    }

    if lower_type.contains("[]")
        || lower_type.contains("array")
        || lower_type.contains("vec<")
        || lower_type.contains("list[")
        || lower_name.ends_with("s") && (lower_name.contains("item") || lower_name.contains("file") || lower_name.contains("row") || lower_name.contains("node"))
    {
        return "collection";
    }

    if lower_type.contains("string")
        || lower_type.contains("str")
        || lower_name.contains("id")
        || lower_name.contains("url")
        || lower_name.contains("path")
        || lower_name.contains("currency")
        || lower_name.contains("token")
        || lower_name.contains("email")
        || lower_name.contains("query")
        || lower_name.contains("name")
    {
        return "string";
    }

    "object"
}

fn build_param_probe(
    file: &str,
    lang: Language,
    sym: &SymbolInfo,
    param: &ParamInfo,
) -> Option<AdversarialProbe> {
    let kind = classify_param_kind(param);
    let fn_name = &sym.name;
    let p_name = &param.name;

    match kind {
        "numeric" => {
            let suggested = match lang {
                Language::Python => format!(
                    "def test_{fn_name}_{p_name}_boundaries():\n    for edge in [0, -1, float('nan'), float('inf')]:\n        # Verify explicit validation or safe handling on {p_name}=edge\n        {fn_name}(edge)"
                ),
                Language::Rust => format!(
                    "#[test]\nfn {fn_name}_{p_name}_boundary_values() {{\n    // Verify zero, negative, and max boundary behavior for `{p_name}`\n    let _ = {fn_name}(0);\n}}"
                ),
                Language::Go => format!(
                    "func Test_{fn_name}_Boundaries(t *testing.T) {{\n\t// Verify 0 and negative boundary behavior for `{p_name}`\n\t_ = {fn_name}(0)\n}}"
                ),
                _ => format!(
                    "test(\"{fn_name} handles boundary & non-finite `{p_name}` values\", () => {{\n  for (const edge of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER]) {{\n    assert.throws(() => {fn_name}(edge));\n  }}\n}});"
                ),
            };
            Some(AdversarialProbe {
                file: file.to_string(),
                symbol: fn_name.clone(),
                category: "numeric-boundary".to_string(),
                description: format!(
                    "Probe `{fn_name}` parameter `{p_name}` with `0`, `-1`, `NaN`, `Infinity`, and exact threshold boundaries."
                ),
                suggested_test_code: suggested,
                source: "deterministic".to_string(),
            })
        }
        "string" => {
            let suggested = match lang {
                Language::Python => format!(
                    "def test_{fn_name}_{p_name}_adversarial_strings():\n    for s in ['', '   ', '\\x00', \"' OR 1=1 --\"]:\n        {fn_name}(s)"
                ),
                Language::Rust => format!(
                    "#[test]\nfn {fn_name}_{p_name}_empty_and_unicode() {{\n    let _ = {fn_name}(\"\");\n    let _ = {fn_name}(\"   \");\n}}"
                ),
                Language::Go => format!(
                    "func Test_{fn_name}_EmptyString(t *testing.T) {{\n\t_ = {fn_name}(\"\")\n}}"
                ),
                _ => format!(
                    "test(\"{fn_name} rejects or normalizes empty/whitespace/Unicode `{p_name}`\", () => {{\n  for (const s of [\"\", \"   \", \"\\u0000\", \"../etc/passwd\"]) {{\n    // Assert explicit validation or safe normalization\n    {fn_name}(s);\n  }}\n}});"
                ),
            };
            Some(AdversarialProbe {
                file: file.to_string(),
                symbol: fn_name.clone(),
                category: "malformed-string".to_string(),
                description: format!(
                    "Probe `{fn_name}` parameter `{p_name}` with empty string `\"\"`, whitespace-only, null-byte, and path/SQL metacharacters."
                ),
                suggested_test_code: suggested,
                source: "deterministic".to_string(),
            })
        }
        "collection" => {
            let suggested = match lang {
                Language::Python => format!(
                    "def test_{fn_name}_empty_{p_name}():\n    {fn_name}([])"
                ),
                Language::Rust => format!(
                    "#[test]\nfn {fn_name}_empty_{p_name}() {{\n    let _ = {fn_name}(&[]);\n}}"
                ),
                _ => format!(
                    "test(\"{fn_name} handles empty `{p_name}` collection without out-of-bounds assumption\", () => {{\n  {fn_name}([]);\n}});"
                ),
            };
            Some(AdversarialProbe {
                file: file.to_string(),
                symbol: fn_name.clone(),
                category: "empty-collection".to_string(),
                description: format!(
                    "Probe `{fn_name}` parameter `{p_name}` with empty collection `[]`, single-element, and duplicate elements."
                ),
                suggested_test_code: suggested,
                source: "deterministic".to_string(),
            })
        }
        _ => {
            let suggested = match lang {
                Language::Python => format!(
                    "def test_{fn_name}_missing_{p_name}():\n    {fn_name}(None)"
                ),
                Language::Typescript | Language::Javascript => format!(
                    "test(\"{fn_name} handles null/undefined or empty `{p_name}` payload safely\", () => {{\n  assert.throws(() => {fn_name}({{}}));\n}});"
                ),
                _ => return None,
            };
            Some(AdversarialProbe {
                file: file.to_string(),
                symbol: fn_name.clone(),
                category: "null-or-partial-input".to_string(),
                description: format!(
                    "Probe `{fn_name}` parameter `{p_name}` with missing/empty fields or nullish payload."
                ),
                suggested_test_code: suggested,
                source: "deterministic".to_string(),
            })
        }
    }
}
