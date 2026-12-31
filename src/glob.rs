use regex::Regex;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

pub fn normalize_path(p: &str) -> String {
    let s = p.replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

fn expand_braces(pattern: &str) -> Vec<String> {
    if let Some(open) = pattern.find('{') {
        if let Some(rel_close) = pattern[open + 1..].find('}') {
            let close = open + 1 + rel_close;
            let prefix = &pattern[..open];
            let suffix = &pattern[close + 1..];
            let inner = &pattern[open + 1..close];
            // Only treat as brace alternation if it doesn't contain nested '{'
            if !inner.contains('{') {
                let mut results = Vec::new();
                for part in inner.split(',') {
                    let combined = format!("{prefix}{part}{suffix}");
                    results.extend(expand_braces(&combined));
                }
                return results;
            }
        }
    }
    vec![pattern.to_string()]
}

fn single_glob_to_regex(glob: &str) -> Option<Regex> {
    let norm = normalize_path(glob);
    let chars: Vec<char> = norm.chars().collect();
    let mut re = String::from("^");
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                if i + 2 < chars.len() && chars[i + 2] == '/' {
                    re.push_str("(?:.+/)?");
                    i += 3;
                    continue;
                }
                re.push_str(".*");
                i += 2;
                continue;
            }
            re.push_str("[^/]*");
            i += 1;
        } else if ch == '?' {
            re.push_str("[^/]");
            i += 1;
        } else if "\\^$+?.()|[]{}".contains(ch) {
            re.push('\\');
            re.push(ch);
            i += 1;
        } else {
            re.push(ch);
            i += 1;
        }
    }
    re.push('$');
    Regex::new(&re).ok()
}

static GLOB_CACHE: OnceLock<RwLock<HashMap<String, Vec<Regex>>>> = OnceLock::new();

fn compiled_glob(raw_pattern: &str) -> Vec<Regex> {
    let lock = GLOB_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = lock.read() {
        if let Some(cached) = guard.get(raw_pattern) {
            return cached.clone();
        }
    }
    let compiled: Vec<Regex> = expand_braces(raw_pattern)
        .into_iter()
        .filter_map(|g| single_glob_to_regex(&g))
        .collect();
    if let Ok(mut guard) = lock.write() {
        guard.insert(raw_pattern.to_string(), compiled.clone());
    }
    compiled
}

pub fn match_glob(file_path: &str, pattern: &str) -> bool {
    let norm = normalize_path(file_path);
    let (is_negated, raw) = if let Some(rest) = pattern.strip_prefix('!') {
        (true, rest)
    } else {
        (false, pattern)
    };
    let regexes = compiled_glob(raw);
    let matched = regexes.iter().any(|re| re.is_match(&norm));
    if is_negated {
        !matched
    } else {
        matched
    }
}

pub fn match_any_glob(file_path: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let norm = normalize_path(file_path);
    let mut matched = false;
    for pat in patterns {
        if pat.starts_with('!') {
            if matched && !match_glob(&norm, pat) {
                matched = false;
            }
        } else if match_glob(&norm, pat) {
            matched = true;
        }
    }
    matched
}
