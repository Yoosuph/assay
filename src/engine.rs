use crate::api_contract::detect_api_breakages;
use crate::assumptions::detect_assumptions;
use crate::ast::analyze_repository_files;
use crate::blast_radius::compute_blast_radius;
use crate::comprehension::{build_comprehension_checklist, compute_summary};
use crate::config::load_config;
use crate::diff::parse_unified_diff;
use crate::git::{
    find_repo_root, get_git_diff, synthesize_added_file_diff, walk_project_files,
};
use crate::glob::{match_any_glob, normalize_path};
use crate::guardrails::evaluate_guardrails;
use crate::llm::run_spec_audit;
use crate::mutator::run_mutation_testing;
use crate::suppressions::{apply_suppressions, collect_file_suppressions};
use crate::types::{
    AssayReport, DiffFile, DiffFileSummary, FileStatus, GuardrailRule, RunAssayOptions, Severity,
};
use chrono::SecondsFormat;
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

fn is_code_audit_extension(rel_path: &str) -> bool {
    static CODE_EXT_RE: OnceLock<Regex> = OnceLock::new();
    let re = CODE_EXT_RE
        .get_or_init(|| Regex::new(r"\.(?:[cm]?[jt]sx?|py|go|rs|sql)$").unwrap());
    re.is_match(rel_path)
}

fn resolve_explicit_files(
    repo_root: &Path,
    cwd: &Path,
    raw_files: &[String],
    ignore_patterns: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());

    for f in raw_files {
        let p = Path::new(f);
        let candidate_abs = if p.is_absolute() {
            p.to_path_buf()
        } else if repo_root.join(p).exists() {
            repo_root.join(p)
        } else {
            cwd.join(p)
        };
        let canon = fs::canonicalize(&candidate_abs).unwrap_or(candidate_abs);
        let rel = if let Ok(stripped) = canon.strip_prefix(&canon_root) {
            normalize_path(&stripped.to_string_lossy())
        } else {
            normalize_path(f)
        };
        if !rel.is_empty()
            && (ignore_patterns.is_empty() || !match_any_glob(&rel, ignore_patterns))
            && seen.insert(rel.clone())
        {
            out.push(rel);
        }
    }
    out
}

pub fn run_assay(opts: RunAssayOptions) -> Result<AssayReport, String> {
    let start_cwd = if opts.cwd.as_os_str().is_empty() {
        std::env::current_dir().map_err(|e| e.to_string())?
    } else {
        opts.cwd.clone()
    };

    let repo_root = find_repo_root(&start_cwd);
    let loaded = load_config(&repo_root, opts.config_path.as_deref())?;
    let ignore_patterns = loaded.config.ignore.clone().unwrap_or_default();

    let all_project_files = walk_project_files(&repo_root, &ignore_patterns);
    let all_files_set: BTreeSet<String> = all_project_files.iter().cloned().collect();

    // Normalized spec path relative to repo_root so `--all --spec spec.md` never includes spec.md in code diff
    let normalized_spec_rel = opts.spec_path.as_ref().map(|sp| {
        let p = Path::new(sp);
        if p.is_absolute() {
            p.strip_prefix(&repo_root)
                .ok()
                .map(|r| normalize_path(&r.to_string_lossy()))
                .unwrap_or_else(|| normalize_path(sp))
        } else {
            normalize_path(sp)
        }
    });

    let (target_files, diff_files, audit_diff_text, resolved_base_ref, target_label, scope_to_diff_lines) =
        if let Some(ref exp_files) = opts.files {
            let resolved = resolve_explicit_files(&repo_root, &start_cwd, exp_files, &ignore_patterns);
            let mut synth = String::new();
            for rf in &resolved {
                if normalized_spec_rel.as_deref() != Some(rf.as_str()) {
                    synth.push_str(&synthesize_added_file_diff(&repo_root, rf));
                }
            }
            let parsed = parse_unified_diff(&synth);
            let label = format!("{} explicit file(s)", resolved.len());
            (resolved, parsed, synth, opts.base_ref.clone(), label, false)
        } else if opts.all_files {
            let mut pseudo_diffs = Vec::with_capacity(all_project_files.len());
            for rel in &all_project_files {
                let line_cnt = fs::read_to_string(repo_root.join(rel))
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                pseudo_diffs.push(DiffFile {
                    path: rel.clone(),
                    old_path: None,
                    status: FileStatus::Added,
                    is_binary: false,
                    additions: line_cnt,
                    deletions: 0,
                    hunks: Vec::new(),
                    added_line_numbers: BTreeSet::new(),
                    removed_line_numbers: BTreeSet::new(),
                });
            }

            let mut spec_diff = String::new();
            if opts.spec_path.is_some() {
                for rel in &all_project_files {
                    if is_code_audit_extension(rel)
                        && normalized_spec_rel.as_deref() != Some(rel.as_str())
                    {
                        spec_diff.push_str(&synthesize_added_file_diff(&repo_root, rel));
                        if spec_diff.len() > 36_000 {
                            break;
                        }
                    }
                }
            }

            let label = format!("all project files ({})", all_project_files.len());
            (
                all_project_files.clone(),
                pseudo_diffs,
                spec_diff,
                opts.base_ref.clone(),
                label,
                false,
            )
        } else {
            let git_diff = get_git_diff(&repo_root, opts.base_ref.as_deref(), opts.staged);
            let parsed: Vec<DiffFile> = parse_unified_diff(&git_diff.diff_text)
                .into_iter()
                .filter(|df| {
                    ignore_patterns.is_empty() || !match_any_glob(&df.path, &ignore_patterns)
                })
                .collect();

            let mut changed_targets = Vec::new();
            let mut seen = BTreeSet::new();
            for df in &parsed {
                if df.status != FileStatus::Deleted && repo_root.join(&df.path).is_file() {
                    let norm = normalize_path(&df.path);
                    if seen.insert(norm.clone()) {
                        changed_targets.push(norm);
                    }
                }
            }

            (
                changed_targets,
                parsed,
                git_diff.diff_text,
                git_diff.resolved_base_ref,
                git_diff.target_label,
                true,
            )
        };

    // Multi-core rayon Tree-sitter AST & import graph analysis across the repository
    let repo_analyses = analyze_repository_files(&repo_root, &all_project_files);

    let entrypoints = loaded.config.entrypoints.clone().unwrap_or_default();
    let blast_radius = compute_blast_radius(&diff_files, &repo_analyses, &entrypoints);

    let raw_suppressions = collect_file_suppressions(&repo_root, &target_files, &diff_files);

    let raw_guardrails = if opts.run_guardrails {
        evaluate_guardrails(
            &repo_root,
            &loaded.effective_rules,
            &target_files,
            &diff_files,
            &repo_analyses,
            scope_to_diff_lines,
        )
    } else {
        Vec::new()
    };

    let raw_assumptions = if opts.run_diff_analysis {
        detect_assumptions(&repo_root, &target_files, &diff_files, scope_to_diff_lines)
    } else {
        Vec::new()
    };

    let api_breakages = if opts.run_diff_analysis {
        struct ContractFilterRule<'a> {
            files: &'a [String],
            exclude: Option<&'a [String]>,
            severity: Severity,
        }

        let mut allow_ret_change = false;
        let mut contract_rules: Vec<ContractFilterRule<'_>> = Vec::new();
        for rule in &loaded.effective_rules {
            if let GuardrailRule::ApiContract {
                files,
                exclude,
                allow_return_type_change,
                severity,
                ..
            } = rule
            {
                if allow_return_type_change.unwrap_or(false) {
                    allow_ret_change = true;
                }
                contract_rules.push(ContractFilterRule {
                    files,
                    exclude: exclude.as_deref(),
                    severity: *severity,
                });
            }
        }

        let mut raw_breakages = detect_api_breakages(
            &repo_root,
            &diff_files,
            resolved_base_ref.as_deref(),
            &all_files_set,
            allow_ret_change,
        );

        if !contract_rules.is_empty() {
            raw_breakages.retain_mut(|b| {
                for cr in &contract_rules {
                    if match_any_glob(&b.file, cr.files)
                        && !cr
                            .exclude
                            .is_some_and(|ex| !ex.is_empty() && match_any_glob(&b.file, ex))
                    {
                        b.severity = cr.severity;
                        return true;
                    }
                }
                true
            });
        }
        raw_breakages
    } else {
        Vec::new()
    };

    let sup_outcome = apply_suppressions(raw_guardrails, raw_assumptions, raw_suppressions);
    let guardrails = sup_outcome.guardrails;
    let mut assumptions = sup_outcome.assumptions;
    let suppressions = sup_outcome.suppressions;
    let suppressed_count = sup_outcome.suppressed_count;

    let mut_cfg = loaded.config.mutation.clone().unwrap_or_default();
    let mut mutation = if opts.run_redteam {
        let test_cmd = opts
            .test_command
            .clone()
            .or_else(|| loaded.config.test_command.clone());
        let max_mutants = opts
            .max_mutants
            .or(mut_cfg.max_mutants)
            .unwrap_or(25);
        let timeout_ms = mut_cfg.timeout_ms.unwrap_or(15_000);
        let concurrency = opts.concurrency.or(mut_cfg.concurrency);

        Some(run_mutation_testing(
            &repo_root,
            &target_files,
            &diff_files,
            &repo_analyses,
            test_cmd.as_deref(),
            max_mutants,
            timeout_ms,
            concurrency,
            scope_to_diff_lines,
        ))
    } else {
        None
    };

    let spec_audit = run_spec_audit(
        &repo_root,
        opts.spec_path.as_deref(),
        &audit_diff_text,
        opts.llm_provider.as_deref(),
        opts.llm_model.as_deref(),
        loaded.config.llm.as_ref(),
    );

    if let Some(ref sa) = spec_audit {
        for a in &sa.assumptions {
            assumptions.push(a.clone());
        }
        if let Some(ref mut m) = mutation {
            for p in &sa.adversarial_tests {
                m.probes.push(p.clone());
            }
        }
    }

    let comprehension_checklist = build_comprehension_checklist(
        &guardrails,
        &assumptions,
        &api_breakages,
        &suppressions,
        &blast_radius,
        mutation.as_ref(),
        spec_audit.as_ref(),
    );

    let fail_on = opts
        .fail_on
        .or(loaded.config.fail_on)
        .unwrap_or(Severity::High);
    let min_mut_score = if opts.run_redteam {
        mut_cfg.min_score
    } else {
        None
    };

    let summary = compute_summary(
        &guardrails,
        &assumptions,
        &api_breakages,
        suppressed_count,
        &blast_radius,
        mutation.as_ref(),
        spec_audit.as_ref(),
        &comprehension_checklist,
        fail_on,
        min_mut_score,
    );

    let diff_summaries: Vec<DiffFileSummary> = diff_files
        .iter()
        .map(|d| DiffFileSummary {
            path: d.path.clone(),
            status: d.status,
            additions: d.additions,
            deletions: d.deletions,
        })
        .collect();

    Ok(AssayReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        repo_root: repo_root.to_string_lossy().into_owned(),
        target: target_label,
        summary,
        diff_files: diff_summaries,
        guardrails,
        assumptions,
        api_breakages,
        suppressions,
        blast_radius,
        mutation,
        spec_audit,
        comprehension_checklist,
    })
}
