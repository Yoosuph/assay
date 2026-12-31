use crate::glob::{match_any_glob, normalize_path};
use ignore::WalkBuilder;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const PROJECT_CONFIG_NAMES: [&str; 4] = [
    ".assay.yml",
    ".assay.yaml",
    "assay.config.yml",
    "assay.config.yaml",
];

const DEFAULT_IGNORES: [&str; 15] = [
    "node_modules",
    ".git",
    "dist",
    "build",
    "coverage",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "vendor",
    ".assay-cache",
];

pub struct GitOutput {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_git(args: &[&str], cwd: &Path) -> GitOutput {
    match Command::new("git").args(args).current_dir(cwd).output() {
        Ok(out) => GitOutput {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Err(e) => GitOutput {
            ok: false,
            stdout: String::new(),
            stderr: e.to_string(),
        },
    }
}

pub fn get_git_top_level(cwd: &Path) -> Option<PathBuf> {
    let res = run_git(&["rev-parse", "--show-toplevel"], cwd);
    if res.ok && !res.stdout.trim().is_empty() {
        fs::canonicalize(res.stdout.trim())
            .ok()
            .or_else(|| Some(PathBuf::from(res.stdout.trim())))
    } else {
        None
    }
}

pub fn find_repo_root(cwd: &Path) -> PathBuf {
    let start_dir = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let git_top = get_git_top_level(&start_dir);

    let mut cur: &Path = &start_dir;
    loop {
        for cfg in &PROJECT_CONFIG_NAMES {
            if cur.join(cfg).exists() {
                return cur.to_path_buf();
            }
        }
        if let Some(ref top) = git_top {
            if cur == top.as_path() {
                return top.clone();
            }
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }

    git_top.unwrap_or(start_dir)
}

fn get_git_subdir_prefix(project_root: &Path) -> Option<String> {
    let top = get_git_top_level(project_root)?;
    let canon_proj = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let rel = canon_proj.strip_prefix(&top).ok()?;
    let rel_str = normalize_path(&rel.to_string_lossy());
    if rel_str.is_empty() || rel_str == "." || rel_str.starts_with("..") {
        None
    } else {
        Some(rel_str)
    }
}

pub fn is_git_repo(cwd: &Path) -> bool {
    run_git(&["rev-parse", "--is-inside-work-tree"], cwd).ok
}

pub fn has_commits(cwd: &Path) -> bool {
    run_git(&["rev-parse", "--verify", "HEAD"], cwd).ok
}

pub struct GitDiffResult {
    pub diff_text: String,
    pub target_label: String,
    pub resolved_base_ref: Option<String>,
}

pub fn get_git_diff(cwd: &Path, base_ref: Option<&str>, staged: bool) -> GitDiffResult {
    if !is_git_repo(cwd) {
        return GitDiffResult {
            diff_text: String::new(),
            target_label: "working-directory".to_string(),
            resolved_base_ref: None,
        };
    }

    let has_prefix = get_git_subdir_prefix(cwd).is_some();

    if staged {
        let mut args = vec!["diff", "--cached", "--unified=3", "--no-color"];
        if has_prefix {
            args.push("--relative");
        }
        let res = run_git(&args, cwd);
        return GitDiffResult {
            diff_text: res.stdout,
            target_label: "staged changes".to_string(),
            resolved_base_ref: if has_commits(cwd) {
                Some("HEAD".to_string())
            } else {
                None
            },
        };
    }

    if let Some(base) = base_ref {
        if base.contains("...") {
            let mut parts = base.splitn(2, "...");
            let left = parts.next().unwrap_or("HEAD");
            let right = parts.next().unwrap_or("HEAD");
            let mb = run_git(
                &[
                    "merge-base",
                    if left.is_empty() { "HEAD" } else { left },
                    if right.is_empty() { "HEAD" } else { right },
                ],
                cwd,
            );
            let mut args = vec!["diff", "--unified=3", "--no-color"];
            if has_prefix {
                args.push("--relative");
            }
            args.push(base);
            let res = run_git(&args, cwd);
            let resolved = if mb.ok && !mb.stdout.trim().is_empty() {
                mb.stdout.trim().to_string()
            } else if !left.is_empty() {
                left.to_string()
            } else {
                base.to_string()
            };
            return GitDiffResult {
                diff_text: res.stdout,
                target_label: format!("diff against {base}"),
                resolved_base_ref: Some(resolved),
            };
        }

        if base.contains("..") {
            let base_part = base.split("..").next().unwrap_or(base).to_string();
            let mut args = vec!["diff", "--unified=3", "--no-color"];
            if has_prefix {
                args.push("--relative");
            }
            args.push(base);
            let res = run_git(&args, cwd);
            return GitDiffResult {
                diff_text: res.stdout,
                target_label: format!("diff against {base}"),
                resolved_base_ref: Some(base_part),
            };
        }

        // Single ref: resolve git merge-base with HEAD so upstream commits on main do not pollute PR checks
        let mut diff_target = base.to_string();
        if has_commits(cwd) {
            let mb = run_git(&["merge-base", base, "HEAD"], cwd);
            if mb.ok && !mb.stdout.trim().is_empty() {
                diff_target = mb.stdout.trim().to_string();
            }
        }
        let mut args = vec!["diff", "--unified=3", "--no-color"];
        if has_prefix {
            args.push("--relative");
        }
        args.push(&diff_target);
        let res = run_git(&args, cwd);
        let label = if diff_target != base {
            let short = &diff_target[..diff_target.len().min(7)];
            format!("diff against {base} (merge-base {short})")
        } else {
            format!("diff against {base}")
        };
        return GitDiffResult {
            diff_text: res.stdout,
            target_label: label,
            resolved_base_ref: Some(diff_target),
        };
    }

    if has_commits(cwd) {
        let mut args = vec!["diff", "HEAD", "--unified=3", "--no-color"];
        if has_prefix {
            args.push("--relative");
        }
        let working_res = run_git(&args, cwd);
        let untracked_res = run_git(&["ls-files", "--others", "--exclude-standard"], cwd);

        let mut combined = working_res.stdout;
        for line in untracked_res.stdout.lines() {
            let rel = line.trim();
            if !rel.is_empty() {
                combined.push_str(&synthesize_added_file_diff(cwd, rel));
            }
        }

        if !combined.trim().is_empty() {
            return GitDiffResult {
                diff_text: combined,
                target_label: "working tree (vs HEAD)".to_string(),
                resolved_base_ref: Some("HEAD".to_string()),
            };
        }

        if run_git(&["rev-parse", "--verify", "HEAD~1"], cwd).ok {
            let mut last_args = vec!["diff", "HEAD~1", "HEAD", "--unified=3", "--no-color"];
            if has_prefix {
                last_args.push("--relative");
            }
            let last_res = run_git(&last_args, cwd);
            return GitDiffResult {
                diff_text: last_res.stdout,
                target_label: "HEAD~1..HEAD".to_string(),
                resolved_base_ref: Some("HEAD~1".to_string()),
            };
        }
    }

    GitDiffResult {
        diff_text: String::new(),
        target_label: "working tree".to_string(),
        resolved_base_ref: None,
    }
}

pub fn synthesize_added_file_diff(repo_root: &Path, rel_path: &str) -> String {
    let full_path = repo_root.join(rel_path);
    let Ok(meta) = fs::metadata(&full_path) else {
        return String::new();
    };
    if !meta.is_file() {
        return String::new();
    }
    let Ok(bytes) = fs::read(&full_path) else {
        return String::new();
    };
    if bytes.contains(&0) {
        return String::new();
    }
    let Ok(content) = String::from_utf8(bytes) else {
        return String::new();
    };
    let lines: Vec<&str> = content.split('\n').collect();
    let norm = normalize_path(rel_path);
    let mut out = format!(
        "diff --git a/{norm} b/{norm}\nnew file mode 100644\n--- /dev/null\n+++ b/{norm}\n@@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for l in lines {
        out.push('+');
        out.push_str(l);
        out.push('\n');
    }
    out
}

pub fn get_file_at_ref(cwd: &Path, git_ref: &str, rel_path: &str) -> Option<String> {
    let norm = normalize_path(rel_path);
    let git_path = if let Some(prefix) = get_git_subdir_prefix(cwd) {
        format!("{prefix}/{norm}")
    } else {
        norm
    };
    let spec = format!("{git_ref}:{git_path}");
    let res = run_git(&["show", &spec], cwd);
    if res.ok {
        Some(res.stdout)
    } else {
        None
    }
}

/// Parallel lock-free file walker powered by ripgrep's `ignore` crate.
/// Includes dotfiles like `.assay.yml` and `.github/workflows/*` while skipping `.git/`, `target/`, `node_modules/`, etc.
pub fn walk_project_files(repo_root: &Path, ignore_patterns: &[String]) -> Vec<String> {
    let results: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let root_buf = repo_root.to_path_buf();

    let walker = WalkBuilder::new(repo_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            !DEFAULT_IGNORES.contains(&name.as_ref())
        })
        .build_parallel();

    walker.run(|| {
        let root_ref = &root_buf;
        let out_ref = &results;
        Box::new(move |entry_res| {
            if let Ok(entry) = entry_res {
                if entry.file_type().is_some_and(|ft| ft.is_file()) {
                    if let Ok(rel) = entry.path().strip_prefix(root_ref) {
                        let norm = normalize_path(&rel.to_string_lossy());
                        if ignore_patterns.is_empty() || !match_any_glob(&norm, ignore_patterns) {
                            if let Ok(mut guard) = out_ref.lock() {
                                guard.push(norm);
                            }
                        }
                    }
                }
            }
            ignore::WalkState::Continue
        })
    });

    let mut files = results.into_inner().unwrap_or_default();
    files.sort();
    files
}
