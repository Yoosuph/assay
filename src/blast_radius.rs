use crate::ast::is_test_file_path;
use crate::glob::{match_any_glob, normalize_path};
use crate::types::{
    BlastRadiusEdge, BlastRadiusNode, BlastRadiusReport, CircularTestWarning, DiffFile,
    DiffLineType, FileAnalysis, FileStatus, Severity, SideEffectCategory,
};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

pub fn compute_blast_radius(
    diff_files: &[DiffFile],
    repo_analyses: &BTreeMap<String, FileAnalysis>,
    entrypoints: &[String],
) -> BlastRadiusReport {
    let changed_set: BTreeSet<String> =
        diff_files.iter().map(|d| normalize_path(&d.path)).collect();

    // Reverse dependency map: target -> set of files importing target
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
    let mut edges: Vec<BlastRadiusEdge> = Vec::new();
    let mut edge_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();

    for changed in &changed_set {
        depth_map.insert(changed.clone(), 0);
        queue.push_back((changed.clone(), 0));
    }

    while let Some((current_file, depth)) = queue.pop_front() {
        if depth >= 6 {
            continue;
        }
        if let Some(dependents) = reverse_deps.get(&current_file) {
            for dep in dependents {
                let key = (dep.clone(), current_file.clone());
                if edge_keys.insert(key) {
                    edges.push(BlastRadiusEdge {
                        from: dep.clone(),
                        to: current_file.clone(),
                    });
                }
                if !depth_map.contains_key(dep) {
                    depth_map.insert(dep.clone(), depth + 1);
                    queue.push_back((dep.clone(), depth + 1));
                }
            }
        }
    }

    let mut direct_dependents = Vec::new();
    let mut transitive_dependents = Vec::new();
    let mut impacted_entrypoints = Vec::new();
    let mut nodes = Vec::new();

    for (file, depth) in &depth_map {
        let analysis = repo_analyses.get(file);
        let is_test = analysis
            .map(|a| a.is_test_file)
            .unwrap_or_else(|| is_test_file_path(file));
        let is_entry = analysis.is_some_and(|a| a.is_entrypoint)
            || (!entrypoints.is_empty() && match_any_glob(file, entrypoints));

        let role = if *depth == 0 {
            "changed"
        } else if *depth == 1 {
            "direct-dependent"
        } else {
            "transitive-dependent"
        };

        if *depth == 1 && !is_test {
            direct_dependents.push(file.clone());
        }
        if *depth >= 2 && !is_test {
            transitive_dependents.push(file.clone());
        }
        if is_entry && !is_test {
            impacted_entrypoints.push(file.clone());
        }

        nodes.push(BlastRadiusNode {
            file: file.clone(),
            role: role.to_string(),
            depth: *depth,
            is_entrypoint: is_entry,
            is_test_file: is_test,
            side_effects: analysis.map(|a| a.side_effects.clone()).unwrap_or_default(),
        });
    }

    nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.file.cmp(&b.file)));
    direct_dependents.sort();
    transitive_dependents.sort();
    impacted_entrypoints.sort();

    let mut touched_side_effects: BTreeMap<String, Vec<String>> = SideEffectCategory::ALL
        .iter()
        .map(|c| (c.as_str().to_string(), Vec::new()))
        .collect();

    for df in diff_files {
        let norm = normalize_path(&df.path);
        if let Some(analysis) = repo_analyses.get(&norm) {
            if analysis.is_test_file {
                continue;
            }
            for se in &analysis.side_effects {
                if let Some(vec) = touched_side_effects.get_mut(se.as_str()) {
                    vec.push(analysis.path.clone());
                }
            }
        }
    }

    // Detect circular testing & weakened assertion risks
    static ASSERT_RE: OnceLock<Regex> = OnceLock::new();
    static SKIP_RE: OnceLock<Regex> = OnceLock::new();
    static CODE_EXT_RE: OnceLock<Regex> = OnceLock::new();

    let assert_re = ASSERT_RE.get_or_init(|| {
        Regex::new(r"\b(?:expect|assert|assert_eq!|assert_ne!|assertEquals|assertThrows|should|toEqual|toBe|toThrow|toHaveBeenCalled)\s*\(").unwrap()
    });
    let skip_re = SKIP_RE.get_or_init(|| {
        Regex::new(r"\b(?:it\.skip|test\.skip|describe\.skip|xit|xdescribe|@pytest\.mark\.skip|t\.Skip|#\[ignore\])\b").unwrap()
    });
    let code_ext_re =
        CODE_EXT_RE.get_or_init(|| Regex::new(r"\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$").unwrap());

    let mut circular_test_warnings = Vec::new();
    let changed_prod_files: Vec<&DiffFile> = diff_files
        .iter()
        .filter(|d| {
            d.status != FileStatus::Deleted
                && !is_test_file_path(&d.path)
                && code_ext_re.is_match(&d.path)
        })
        .collect();
    let changed_test_files: Vec<&DiffFile> = diff_files
        .iter()
        .filter(|d| is_test_file_path(&d.path))
        .collect();

    for tf in &changed_test_files {
        let mut removed_assertions = 0usize;
        let mut added_assertions = 0usize;
        let mut added_skips = 0usize;

        for hunk in &tf.hunks {
            for line in &hunk.lines {
                let is_assert = assert_re.is_match(&line.content);
                if line.line_type == DiffLineType::Remove && is_assert {
                    removed_assertions += 1;
                }
                if line.line_type == DiffLineType::Add && is_assert {
                    added_assertions += 1;
                }
                if line.line_type == DiffLineType::Add && skip_re.is_match(&line.content) {
                    added_skips += 1;
                }
            }
        }

        if removed_assertions > 0 && removed_assertions > added_assertions {
            circular_test_warnings.push(CircularTestWarning {
                severity: Severity::High,
                kind: "deleted-assertions".to_string(),
                file: tf.path.clone(),
                message: format!(
                    "Removed {removed_assertions} assertion(s) while adding only {added_assertions} — verify existing guarantees were not weakened to make the diff pass."
                ),
            });
        }
        if added_skips > 0 {
            circular_test_warnings.push(CircularTestWarning {
                severity: Severity::High,
                kind: "skipped-tests".to_string(),
                file: tf.path.clone(),
                message: format!("Added {added_skips} skipped test(s) (.skip / xit / #[ignore]) in this diff."),
            });
        }
    }

    for pf in changed_prod_files {
        let norm = normalize_path(&pf.path);
        let all_test_deps: Vec<String> = reverse_deps
            .get(&norm)
            .map(|s| {
                s.iter()
                    .filter(|d| is_test_file_path(d))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let untouched_tests: Vec<&String> = all_test_deps
            .iter()
            .filter(|t| !changed_set.contains(*t))
            .collect();
        let co_changed_tests: Vec<String> = all_test_deps
            .iter()
            .filter(|t| changed_set.contains(*t))
            .cloned()
            .collect();

        if !co_changed_tests.is_empty() && untouched_tests.is_empty() && pf.additions >= 10 {
            circular_test_warnings.push(CircularTestWarning {
                severity: Severity::Medium,
                kind: "co-changed-without-baseline".to_string(),
                file: norm,
                message: format!(
                    "Implementation and its only test file(s) ({}) were modified together with no untouched regression test coverage. Run adversarial mutation testing (`assay redteam`) to break circular verification.",
                    co_changed_tests.join(", ")
                ),
            });
        } else if all_test_deps.is_empty() && changed_test_files.is_empty() && pf.additions >= 15 {
            circular_test_warnings.push(CircularTestWarning {
                severity: Severity::Medium,
                kind: "untested-production-change".to_string(),
                file: norm,
                message: format!(
                    "Modified {} lines in production code with no test files importing this module or changed in this diff.",
                    pf.additions
                ),
            });
        }
    }

    BlastRadiusReport {
        changed_files: changed_set.into_iter().collect(),
        direct_dependents,
        transitive_dependents,
        impacted_entrypoints,
        touched_side_effects,
        nodes,
        edges,
        circular_test_warnings,
        total_additions: diff_files.iter().map(|f| f.additions).sum(),
        total_deletions: diff_files.iter().map(|f| f.deletions).sum(),
    }
}
