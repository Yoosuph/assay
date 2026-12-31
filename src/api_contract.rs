use crate::ast::{analyze_file_content, is_test_file_path, load_path_aliases};
use crate::git::get_file_at_ref;
use crate::glob::normalize_path;
use crate::types::{ApiBreakage, DiffFile, FileStatus, InterfaceMemberInfo, Severity, SymbolInfo};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub fn detect_api_breakages(
    repo_root: &Path,
    diff_files: &[DiffFile],
    base_ref: Option<&str>,
    all_files_set: &BTreeSet<String>,
    allow_return_type_change: bool,
) -> Vec<ApiBreakage> {
    let Some(base) = base_ref else {
        return Vec::new();
    };

    static EXT_RE: OnceLock<Regex> = OnceLock::new();
    let ext_re = EXT_RE.get_or_init(|| Regex::new(r"\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$").unwrap());

    let aliases = load_path_aliases(repo_root, all_files_set);
    let mut breakages = Vec::new();

    for df in diff_files {
        let rel = normalize_path(&df.path);
        if df.status == FileStatus::Added || is_test_file_path(&rel) || !ext_re.is_match(&rel) {
            continue;
        }

        let old_path = df.old_path.as_deref().unwrap_or(&rel);
        let Some(before_content) = get_file_at_ref(repo_root, base, old_path) else {
            continue;
        };

        let after_symbols: Vec<SymbolInfo> = if df.status == FileStatus::Deleted {
            Vec::new()
        } else {
            let Ok(after_content) = fs::read_to_string(repo_root.join(&rel)) else {
                continue;
            };
            analyze_file_content(&rel, &after_content, all_files_set, Some(&aliases)).symbols
        };

        let before_analysis =
            analyze_file_content(old_path, &before_content, all_files_set, Some(&aliases));

        // Preserve original symbol order via Vec + lookup map
        let before_exports: Vec<(String, SymbolInfo)> = before_analysis
            .symbols
            .into_iter()
            .filter(|s| s.exported)
            .map(|s| (format!("{}:{}", s.kind, s.name), s))
            .collect();

        let after_exports: BTreeMap<String, SymbolInfo> = after_symbols
            .into_iter()
            .filter(|s| s.exported)
            .map(|s| (format!("{}:{}", s.kind, s.name), s))
            .collect();

        for (key, before_sym) in before_exports {
            let Some(after_sym) = after_exports.get(&key) else {
                breakages.push(ApiBreakage {
                    file: rel.clone(),
                    line: before_sym.line,
                    symbol: before_sym.name.clone(),
                    kind: "removed-export".to_string(),
                    severity: if before_sym.kind == "route" {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    before: before_sym.signature.clone(),
                    after: "<removed>".to_string(),
                    message: format!(
                        "Exported {} `{}` was removed or un-exported (potential breaking change for downstream callers).",
                        before_sym.kind, before_sym.name
                    ),
                });
                continue;
            };

            if before_sym.kind == "function" || before_sym.kind == "method" {
                // 1. Added required parameter(s)
                if after_sym.params.len() > before_sym.params.len() {
                    let added_req: Vec<String> = after_sym.params[before_sym.params.len()..]
                        .iter()
                        .filter(|p| !p.optional && !p.has_default)
                        .map(|p| p.name.clone())
                        .collect();
                    if !added_req.is_empty() {
                        breakages.push(ApiBreakage {
                            file: rel.clone(),
                            line: after_sym.line,
                            symbol: after_sym.name.clone(),
                            kind: "param-added-required".to_string(),
                            severity: Severity::High,
                            before: before_sym.signature.clone(),
                            after: after_sym.signature.clone(),
                            message: format!(
                                "Added required parameter(s) ({}) to exported {} `{}`. Existing callers will break unless made optional or given defaults.",
                                added_req.join(", "),
                                after_sym.kind,
                                after_sym.name
                            ),
                        });
                    }
                }

                // 2. Removed parameter(s)
                if after_sym.params.len() < before_sym.params.len() {
                    let removed: Vec<String> = before_sym.params[after_sym.params.len()..]
                        .iter()
                        .map(|p| p.name.clone())
                        .collect();
                    breakages.push(ApiBreakage {
                        file: rel.clone(),
                        line: after_sym.line,
                        symbol: after_sym.name.clone(),
                        kind: "param-removed".to_string(),
                        severity: Severity::High,
                        before: before_sym.signature.clone(),
                        after: after_sym.signature.clone(),
                        message: format!(
                            "Removed parameter(s) ({}) from exported {} `{}`; callers still passing {} argument(s) may fail to compile or silently drop arguments.",
                            removed.join(", "),
                            after_sym.kind,
                            after_sym.name,
                            before_sym.params.len()
                        ),
                    });
                }

                // 3. Shared parameter type or requiredness change
                let shared = before_sym.params.len().min(after_sym.params.len());
                for i in 0..shared {
                    let bp = &before_sym.params[i];
                    let ap = &after_sym.params[i];
                    if bp.optional && !ap.optional && !ap.has_default {
                        breakages.push(ApiBreakage {
                            file: rel.clone(),
                            line: after_sym.line,
                            symbol: after_sym.name.clone(),
                            kind: "param-added-required".to_string(),
                            severity: Severity::High,
                            before: format!("{}?: {}", bp.name, bp.param_type),
                            after: format!("{}: {}", ap.name, ap.param_type),
                            message: format!(
                                "Optional parameter `{}` of `{}` became required.",
                                ap.name, after_sym.name
                            ),
                        });
                    } else if bp.param_type != ap.param_type
                        && bp.param_type != "unknown"
                        && ap.param_type != "unknown"
                    {
                        breakages.push(ApiBreakage {
                            file: rel.clone(),
                            line: after_sym.line,
                            symbol: after_sym.name.clone(),
                            kind: "param-type-changed".to_string(),
                            severity: Severity::High,
                            before: format!("{}: {}", bp.name, bp.param_type),
                            after: format!("{}: {}", ap.name, ap.param_type),
                            message: format!(
                                "Parameter `{}` of `{}` changed type from `{}` to `{}`.",
                                ap.name, after_sym.name, bp.param_type, ap.param_type
                            ),
                        });
                    }
                }

                // 4. Return type change
                if !allow_return_type_change {
                    if let (Some(ref br), Some(ref ar)) =
                        (&before_sym.return_type, &after_sym.return_type)
                    {
                        if br != ar {
                            breakages.push(ApiBreakage {
                                file: rel.clone(),
                                line: after_sym.line,
                                symbol: after_sym.name.clone(),
                                kind: "return-type-changed".to_string(),
                                severity: Severity::Medium,
                                before: br.clone(),
                                after: ar.clone(),
                                message: format!(
                                    "Return type of `{}` changed from `{br}` to `{ar}`.",
                                    after_sym.name
                                ),
                            });
                        }
                    }
                }
            } else if before_sym.kind == "interface" {
                let (Some(bm_list), Some(am_list)) = (
                    before_sym.interface_members.as_ref(),
                    after_sym.interface_members.as_ref(),
                ) else {
                    continue;
                };
                let before_map: BTreeMap<&str, &InterfaceMemberInfo> =
                    bm_list.iter().map(|m| (m.name.as_str(), m)).collect();
                let after_map: BTreeMap<&str, &InterfaceMemberInfo> =
                    am_list.iter().map(|m| (m.name.as_str(), m)).collect();
                let mut issues = Vec::new();

                for (m_name, bm) in &before_map {
                    match after_map.get(m_name) {
                        None => issues.push(format!("removed member `{m_name}`")),
                        Some(am) if bm.member_type != am.member_type => issues.push(format!(
                            "changed `{m_name}` type ({} -> {})",
                            bm.member_type, am.member_type
                        )),
                        Some(am) if bm.optional && !am.optional => {
                            issues.push(format!("made optional member `{m_name}` required"))
                        }
                        _ => {}
                    }
                }
                for (m_name, am) in &after_map {
                    if !before_map.contains_key(m_name) && !am.optional {
                        issues.push(format!(
                            "added required member `{m_name}: {}`",
                            am.member_type
                        ));
                    }
                }
                if !issues.is_empty() {
                    breakages.push(ApiBreakage {
                        file: rel.clone(),
                        line: after_sym.line,
                        symbol: after_sym.name.clone(),
                        kind: "signature-changed".to_string(),
                        severity: Severity::High,
                        before: before_sym.signature.clone(),
                        after: after_sym.signature.clone(),
                        message: format!(
                            "Breaking change in exported interface `{}`: {}.",
                            after_sym.name,
                            issues.join("; ")
                        ),
                    });
                }
            } else if (before_sym.kind == "interface" || before_sym.kind == "type")
                && before_sym.signature != after_sym.signature
            {
                breakages.push(ApiBreakage {
                    file: rel.clone(),
                    line: after_sym.line,
                    symbol: after_sym.name.clone(),
                    kind: "signature-changed".to_string(),
                    severity: Severity::Medium,
                    before: before_sym.signature.clone(),
                    after: after_sym.signature.clone(),
                    message: format!(
                        "Exported {} `{}` definition changed; verify backwards compatibility for consumers.",
                        after_sym.kind, after_sym.name
                    ),
                });
            }
        }
    }

    breakages
}
