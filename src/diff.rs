use crate::glob::normalize_path;
use crate::types::{DiffFile, DiffHunk, DiffLine, DiffLineType, FileStatus};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub fn parse_unified_diff(diff_text: &str) -> Vec<DiffFile> {
    if diff_text.trim().is_empty() {
        return Vec::new();
    }

    static HEADER_RE: OnceLock<Regex> = OnceLock::new();
    static HUNK_RE: OnceLock<Regex> = OnceLock::new();
    let header_re = HEADER_RE.get_or_init(|| Regex::new(r"^diff --git a/(.+?) b/(.+)$").unwrap());
    let hunk_re = HUNK_RE
        .get_or_init(|| Regex::new(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$").unwrap());

    let mut files: Vec<DiffFile> = Vec::new();
    let mut current_file: Option<DiffFile> = None;
    let mut old_line: usize = 0;
    let mut new_line: usize = 0;

    for raw_line in diff_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if line.starts_with("diff --git ") {
            if let Some(f) = current_file.take() {
                files.push(f);
            }
            let (old_path, new_path) = if let Some(caps) = header_re.captures(line) {
                (
                    Some(normalize_path(&caps[1])),
                    normalize_path(&caps[2]),
                )
            } else {
                (None, String::new())
            };
            current_file = Some(DiffFile {
                path: new_path,
                old_path,
                status: FileStatus::Modified,
                is_binary: false,
                additions: 0,
                deletions: 0,
                hunks: Vec::new(),
                added_line_numbers: BTreeSet::new(),
                removed_line_numbers: BTreeSet::new(),
            });
            continue;
        }

        let Some(ref mut cf) = current_file else {
            continue;
        };

        if line.starts_with("new file mode ") {
            cf.status = FileStatus::Added;
            cf.old_path = None;
            continue;
        }
        if line.starts_with("deleted file mode ") {
            cf.status = FileStatus::Deleted;
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            cf.status = FileStatus::Renamed;
            cf.old_path = Some(normalize_path(rest.trim()));
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename to ") {
            cf.status = FileStatus::Renamed;
            cf.path = normalize_path(rest.trim());
            continue;
        }
        if line.starts_with("Binary files ") || line == "GIT binary patch" {
            cf.is_binary = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let p = rest.trim();
            if p == "/dev/null" {
                cf.status = FileStatus::Added;
                cf.old_path = None;
            } else if let Some(stripped) = p.strip_prefix("a/") {
                cf.old_path = Some(normalize_path(stripped));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let p = rest.trim();
            if p == "/dev/null" {
                cf.status = FileStatus::Deleted;
            } else if let Some(stripped) = p.strip_prefix("b/") {
                cf.path = normalize_path(stripped);
            }
            continue;
        }

        if line.starts_with("@@ ") {
            if let Some(caps) = hunk_re.captures(line) {
                old_line = caps[1].parse().unwrap_or(1);
                let old_count = caps
                    .get(2)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(1);
                new_line = caps[3].parse().unwrap_or(1);
                let new_count = caps
                    .get(4)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(1);
                let header = caps
                    .get(5)
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();

                cf.hunks.push(DiffHunk {
                    old_start: old_line,
                    old_count,
                    new_start: new_line,
                    new_count,
                    header,
                    lines: Vec::new(),
                });
            }
            continue;
        }

        let Some(current_hunk) = cf.hunks.last_mut() else {
            continue;
        };

        if line.starts_with("\\ No newline at end of file") {
            continue;
        }

        if let Some(added) = line.strip_prefix('+') {
            current_hunk.lines.push(DiffLine {
                line_type: DiffLineType::Add,
                content: added.to_string(),
                old_line_number: None,
                new_line_number: Some(new_line),
            });
            cf.added_line_numbers.insert(new_line);
            cf.additions += 1;
            new_line += 1;
        } else if let Some(removed) = line.strip_prefix('-') {
            current_hunk.lines.push(DiffLine {
                line_type: DiffLineType::Remove,
                content: removed.to_string(),
                old_line_number: Some(old_line),
                new_line_number: None,
            });
            cf.removed_line_numbers.insert(old_line);
            cf.deletions += 1;
            old_line += 1;
        } else if line.starts_with(' ') || line.is_empty() {
            let old_seen = current_hunk
                .lines
                .iter()
                .filter(|l| l.line_type != DiffLineType::Add)
                .count();
            let new_seen = current_hunk
                .lines
                .iter()
                .filter(|l| l.line_type != DiffLineType::Remove)
                .count();
            let in_bounds = old_seen < current_hunk.old_count || new_seen < current_hunk.new_count;
            if line.is_empty() && !in_bounds {
                continue;
            }
            current_hunk.lines.push(DiffLine {
                line_type: DiffLineType::Context,
                content: line.strip_prefix(' ').unwrap_or("").to_string(),
                old_line_number: Some(old_line),
                new_line_number: Some(new_line),
            });
            old_line += 1;
            new_line += 1;
        }
    }

    if let Some(f) = current_file {
        files.push(f);
    }

    files
}
