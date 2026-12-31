use crate::glob::normalize_path;
use crate::types::{AssumptionFinding, DiffFile, FileStatus, GuardrailViolation, SuppressionEntry};
use regex::Regex;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

struct ParsedDirective {
    rule_ids: Vec<String>,
    reason: String,
    is_inline_code: bool,
}

fn parse_directive(line_text: &str) -> Option<ParsedDirective> {
    static IGNORE_RE: OnceLock<Regex> = OnceLock::new();
    let re = IGNORE_RE.get_or_init(|| {
        Regex::new(
            r"(?://|#|\*+)\s*assay-ignore(?:-next-line)?(?:\s+([A-Za-z0-9_./*,-]+(?:\s*,\s*[A-Za-z0-9_./*-]+)*))?(?:\s*(?::|--|-)\s*(.*?))?(?:\*/)?\s*$",
        )
        .unwrap()
    });

    let mat = re.find(line_text)?;
    let caps = re.captures(line_text)?;
    let prefix = line_text[..mat.start()].trim();
    // Ignore directives embedded inside string literals
    let unescaped_quotes = prefix.chars().filter(|&c| c == '"').count();
    if unescaped_quotes % 2 == 1 {
        return None;
    }
    // Handle `/* assay-ignore ... */` where `/` preceded `*+`
    let prefix_clean = prefix.strip_suffix('/').unwrap_or(prefix).trim();
    let is_inline_code = !prefix_clean.is_empty();

    let raw_targets = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
    let raw_reason = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");

    let mut rule_ids: Vec<String> = if raw_targets.is_empty() {
        vec!["*".to_string()]
    } else {
        raw_targets
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    if rule_ids.is_empty() {
        rule_ids.push("*".to_string());
    }

    Some(ParsedDirective {
        rule_ids,
        reason: raw_reason.to_string(),
        is_inline_code,
    })
}

pub fn collect_file_suppressions(
    repo_root: &Path,
    target_files: &[String],
    diff_files: &[DiffFile],
) -> Vec<SuppressionEntry> {
    let diff_map: BTreeMap<String, &DiffFile> = diff_files
        .iter()
        .map(|df| (normalize_path(&df.path), df))
        .collect();

    let mut entries = Vec::new();

    for raw_rel in target_files {
        let rel = normalize_path(raw_rel);
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".md")
            || lower.ends_with(".txt")
            || lower.ends_with(".rst")
            || crate::ast::is_test_file_path(&rel)
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(repo_root.join(&rel)) else {
            continue;
        };
        let lines: Vec<&str> = content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let df_opt = diff_map.get(&rel);

        for (i, line) in lines.iter().enumerate() {
            let Some(parsed) = parse_directive(line) else {
                continue;
            };
            let line_num = i + 1;
            let mut target_line = line_num;

            if !parsed.is_inline_code {
                for (j, next_line) in lines
                    .iter()
                    .enumerate()
                    .take((i + 6).min(lines.len()))
                    .skip(i + 1)
                {
                    let nt = next_line.trim();
                    if nt.is_empty()
                        || nt.starts_with("//")
                        || nt.starts_with('#')
                        || nt.starts_with("/*")
                        || nt.starts_with('*')
                    {
                        continue;
                    }
                    target_line = j + 1;
                    break;
                }
            }

            let is_new_in_diff = df_opt.is_some_and(|df| {
                df.added_line_numbers.contains(&line_num)
                    || (df.status == FileStatus::Added && df.added_line_numbers.is_empty())
            });

            entries.push(SuppressionEntry {
                file: rel.clone(),
                line: line_num,
                target_line,
                rule_ids: parsed.rule_ids,
                reason: parsed.reason,
                is_new_in_diff,
                matched_count: 0,
            });
        }
    }

    entries
}

fn rule_matches(targets: &[String], actual_id: &str, short_alias: Option<&str>) -> bool {
    for t in targets {
        if t == "*" || t == "all" || t == actual_id {
            return true;
        }
        if short_alias.is_some_and(|sa| t == sa) {
            return true;
        }
        if actual_id.ends_with(&format!("/{t}")) {
            return true;
        }
    }
    false
}

pub struct SuppressionOutcome {
    pub guardrails: Vec<GuardrailViolation>,
    pub assumptions: Vec<AssumptionFinding>,
    pub suppressions: Vec<SuppressionEntry>,
    pub suppressed_count: usize,
}

pub fn apply_suppressions(
    guardrails: Vec<GuardrailViolation>,
    assumptions: Vec<AssumptionFinding>,
    mut suppressions: Vec<SuppressionEntry>,
) -> SuppressionOutcome {
    if suppressions.is_empty() {
        return SuppressionOutcome {
            guardrails,
            assumptions,
            suppressions,
            suppressed_count: 0,
        };
    }

    let mut suppressed_count = 0usize;

    let filtered_guardrails: Vec<GuardrailViolation> = guardrails
        .into_iter()
        .filter(|v| {
            let v_file = normalize_path(&v.file);
            for s in &mut suppressions {
                if s.file == v_file
                    && (v.line == s.line || v.line == s.target_line)
                    && rule_matches(&s.rule_ids, &v.rule_id, None)
                {
                    s.matched_count += 1;
                    suppressed_count += 1;
                    return false;
                }
            }
            true
        })
        .collect();

    let filtered_assumptions: Vec<AssumptionFinding> = assumptions
        .into_iter()
        .filter(|a| {
            let a_file = normalize_path(&a.file);
            let full_id = format!("assay/assumption/{}", a.category.as_str());
            for s in &mut suppressions {
                if s.file == a_file
                    && (a.line == s.line || a.line == s.target_line)
                    && rule_matches(&s.rule_ids, &full_id, Some("assumptions"))
                {
                    s.matched_count += 1;
                    suppressed_count += 1;
                    return false;
                }
            }
            true
        })
        .collect();

    SuppressionOutcome {
        guardrails: filtered_guardrails,
        assumptions: filtered_assumptions,
        suppressions,
        suppressed_count,
    }
}
