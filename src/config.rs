use crate::types::{AssayConfig, GuardrailRule, MutationConfig, Severity};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const CONFIG_CANDIDATES: [&str; 4] = [
    ".assay.yml",
    ".assay.yaml",
    "assay.config.yml",
    "assay.config.yaml",
];

pub fn get_preset_rules(preset: &str) -> Vec<GuardrailRule> {
    let mut rules = vec![
        GuardrailRule::AstInvariant {
            id: "assay/no-empty-catch".to_string(),
            name: "No silent catch blocks".to_string(),
            description: None,
            severity: Severity::High,
            enabled: Some(true),
            files: Some(vec!["**/*.{ts,tsx,js,jsx,mts,mjs}".to_string()]),
            exclude: Some(vec![
                "**/*.test.*".to_string(),
                "**/*.spec.*".to_string(),
                "**/tests/**".to_string(),
            ]),
            check: "no-empty-catch".to_string(),
            remediation: Some(
                "Log, rethrow, or explicitly handle the error with a documented fallback instead of swallowing it."
                    .to_string(),
            ),
        },
        GuardrailRule::ForbidPattern {
            id: "assay/no-hardcoded-secrets".to_string(),
            name: "No hardcoded secrets or default secret fallbacks".to_string(),
            description: None,
            severity: Severity::Critical,
            enabled: Some(true),
            files: vec!["**/*.{ts,tsx,js,jsx,py,go,rs,yml,yaml,env}".to_string()],
            exclude: Some(vec![
                "**/*.test.*".to_string(),
                "**/*.spec.*".to_string(),
                "**/tests/**".to_string(),
                "**/examples/**".to_string(),
            ]),
            pattern: r#"(?:(?:api[_-]?key|secret|private[_-]?key|jwt[_-]?secret|password)\s*[:=]\s*['"][A-Za-z0-9_\-./+=]{12,}['"]|process\.env\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*['"][^'"]+['"])"#.to_string(),
            ignore_comments: Some(true),
            multiline: Some(false),
            remediation: Some(
                "Fail fast on missing secret environment variables instead of falling back to hardcoded values."
                    .to_string(),
            ),
        },
        GuardrailRule::ForbidPattern {
            id: "assay/no-raw-sql-interpolation".to_string(),
            name: "No string interpolation in SQL queries".to_string(),
            description: None,
            severity: Severity::Critical,
            enabled: Some(true),
            files: vec!["**/*.{ts,tsx,js,jsx,py,go,rs}".to_string()],
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            pattern: r#"(?:`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}|f['"]{1,3}\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{[^}]+\}|format!\(\s*"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{|(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*\+\s*[a-zA-Z_$])"#.to_string(),
            ignore_comments: Some(true),
            multiline: Some(true),
            remediation: Some(
                "Use parameterized queries ($1, ?, or ORM bindings) to prevent SQL injection."
                    .to_string(),
            ),
        },
        GuardrailRule::ForbidPattern {
            id: "assay/no-eval-or-unsafe-exec".to_string(),
            name: "No eval() or dynamic Function()".to_string(),
            description: None,
            severity: Severity::Critical,
            enabled: Some(true),
            files: vec!["**/*.{ts,tsx,js,jsx}".to_string()],
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            pattern: r"\b(?:eval\s*\(|new\s+Function\s*\()".to_string(),
            ignore_comments: Some(true),
            multiline: Some(false),
            remediation: Some(
                "Avoid executing arbitrary strings as code; use structured parsers or safe dispatch maps."
                    .to_string(),
            ),
        },
    ];

    if preset == "minimal" {
        return rules;
    }

    rules.extend(vec![
        GuardrailRule::AstInvariant {
            id: "assay/no-floating-fetch-timeout".to_string(),
            name: "External HTTP calls must set a timeout or AbortSignal".to_string(),
            description: None,
            severity: Severity::Medium,
            enabled: Some(true),
            files: Some(vec!["**/*.{ts,tsx,js,jsx}".to_string()]),
            exclude: Some(vec![
                "**/*.test.*".to_string(),
                "**/*.spec.*".to_string(),
                "**/tests/**".to_string(),
            ]),
            check: "no-floating-fetch-without-timeout".to_string(),
            remediation: Some(
                "Pass `signal: AbortSignal.timeout(...)` or a bounded timeout option so upstream stalls cannot hang workers."
                    .to_string(),
            ),
        },
        GuardrailRule::AstInvariant {
            id: "assay/no-broad-type-assertion".to_string(),
            name: "Avoid double type assertions (`as unknown as` / `as any`)".to_string(),
            description: None,
            severity: Severity::Medium,
            enabled: Some(true),
            files: Some(vec!["**/*.{ts,tsx,mts}".to_string()]),
            exclude: Some(vec![
                "**/*.test.*".to_string(),
                "**/*.spec.*".to_string(),
                "**/tests/**".to_string(),
            ]),
            check: "no-broad-type-assertion".to_string(),
            remediation: Some(
                "Validate external/unknown data at runtime with a type guard or schema parser instead of silencing the compiler."
                    .to_string(),
            ),
        },
        GuardrailRule::ForbidPattern {
            id: "assay/no-ts-suppression".to_string(),
            name: "Avoid @ts-ignore / @ts-nocheck suppressions".to_string(),
            description: None,
            severity: Severity::Medium,
            enabled: Some(true),
            files: vec!["**/*.{ts,tsx,mts}".to_string()],
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            pattern: r"@ts-(?:ignore|nocheck)\b".to_string(),
            ignore_comments: Some(false),
            multiline: Some(false),
            remediation: Some(
                "Fix the underlying type error or use `@ts-expect-error` with an explicit justification."
                    .to_string(),
            ),
        },
        GuardrailRule::ForbidPattern {
            id: "assay/no-insecure-tls".to_string(),
            name: "Never disable TLS certificate verification".to_string(),
            description: None,
            severity: Severity::Critical,
            enabled: Some(true),
            files: vec!["**/*.{ts,tsx,js,jsx,py,go,rs}".to_string()],
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            pattern: r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\x22]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|danger_accept_invalid_certs\s*\(\s*true)".to_string(),
            ignore_comments: Some(true),
            multiline: Some(false),
            remediation: Some(
                "Keep TLS certificate verification enabled in all non-test environments."
                    .to_string(),
            ),
        },
        GuardrailRule::FilePolicy {
            id: "assay/diff-comprehension-budget".to_string(),
            name: "Diff size comprehension budget".to_string(),
            description: None,
            severity: Severity::Medium,
            enabled: Some(true),
            max_changed_lines: Some(600),
            max_changed_files: Some(20),
            require_test_co_change: None,
            sensitive_paths: None,
            remediation: Some(
                "Split large AI-assisted changes into smaller, independently verifiable PRs so reviewers maintain a mental model."
                    .to_string(),
            ),
        },
    ]);

    if preset == "recommended" {
        return rules;
    }

    rules.extend(vec![
        GuardrailRule::AstInvariant {
            id: "assay/no-unchecked-env".to_string(),
            name: "Do not assert process.env with non-null `!`".to_string(),
            description: None,
            severity: Severity::High,
            enabled: Some(true),
            files: Some(vec!["**/*.{ts,tsx,mts}".to_string()]),
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            check: "no-unchecked-env".to_string(),
            remediation: Some(
                "Validate environment variables explicitly on startup and throw a clear error if missing."
                    .to_string(),
            ),
        },
        GuardrailRule::AstInvariant {
            id: "assay/no-unbounded-loop".to_string(),
            name: "Avoid unbounded while(true) loops without explicit cap".to_string(),
            description: None,
            severity: Severity::Medium,
            enabled: Some(true),
            files: Some(vec!["**/*.{ts,tsx,js,jsx}".to_string()]),
            exclude: Some(vec!["**/*.test.*".to_string(), "**/*.spec.*".to_string()]),
            check: "no-unbounded-loop".to_string(),
            remediation: Some(
                "Bound retries and polling loops with a maximum attempt counter or deadline."
                    .to_string(),
            ),
        },
        GuardrailRule::AstInvariant {
            id: "assay/no-console-in-prod".to_string(),
            name: "Avoid raw console.log in production source".to_string(),
            description: None,
            severity: Severity::Low,
            enabled: Some(true),
            files: Some(vec!["src/**/*.{ts,tsx,js,jsx}".to_string()]),
            exclude: Some(vec![
                "**/*.test.*".to_string(),
                "**/*.spec.*".to_string(),
                "**/cli.ts".to_string(),
            ]),
            check: "no-console-in-prod".to_string(),
            remediation: Some("Use a structured logger instead of `console.log`.".to_string()),
        },
    ]);

    rules
}

pub fn detect_test_command(repo_root: &Path) -> Option<String> {
    let pkg_path = repo_root.join("package.json");
    if pkg_path.exists() {
        if let Ok(raw) = fs::read_to_string(&pkg_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(test_script) = val
                    .get("scripts")
                    .and_then(|s| s.get("test"))
                    .and_then(|t| t.as_str())
                {
                    if !test_script.contains("no test specified")
                        && !test_script.contains("./target/release/assay")
                    {
                        // Avoid choosing npm test if package.json merely wraps cargo test on a Rust repo
                        if test_script.trim() == "cargo test" && repo_root.join("Cargo.toml").exists() {
                            return Some("cargo test".to_string());
                        }
                        return Some("npm test".to_string());
                    }
                }
            }
        }
    }
    if repo_root.join("Cargo.toml").exists() {
        return Some("cargo test".to_string());
    }
    if repo_root.join("pytest.ini").exists() || repo_root.join("pyproject.toml").exists() {
        return Some("pytest".to_string());
    }
    if repo_root.join("go.mod").exists() {
        return Some("go test ./...".to_string());
    }
    None
}

pub struct LoadedConfig {
    pub config: AssayConfig,
    pub config_path: Option<PathBuf>,
    pub effective_rules: Vec<GuardrailRule>,
}

pub fn load_config(
    repo_root: &Path,
    explicit_config_path: Option<&str>,
) -> Result<LoadedConfig, String> {
    let chosen_path = if let Some(exp) = explicit_config_path {
        let p = Path::new(exp);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        };
        if !resolved.exists() {
            return Err(format!(
                "Assay config file not found: {}",
                resolved.display()
            ));
        }
        Some(resolved)
    } else {
        CONFIG_CANDIDATES
            .iter()
            .map(|c| repo_root.join(c))
            .find(|p| p.exists())
    };

    let user_config: AssayConfig = if let Some(ref cp) = chosen_path {
        let raw = fs::read_to_string(cp)
            .map_err(|e| format!("Failed reading config {}: {e}", cp.display()))?;
        if raw.trim().is_empty() {
            AssayConfig::default()
        } else {
            yaml_serde::from_str(&raw)
                .map_err(|e| format!("Invalid YAML in {}: {e}", cp.display()))?
        }
    } else {
        AssayConfig::default()
    };

    let preset = user_config
        .preset
        .clone()
        .unwrap_or_else(|| "recommended".to_string());
    let preset_rules = get_preset_rules(&preset);

    // Preserve deterministic order while letting user rules override or disable preset rules by ID
    let mut order: Vec<String> = Vec::new();
    let mut merged: BTreeMap<String, GuardrailRule> = BTreeMap::new();

    for r in preset_rules {
        order.push(r.id().to_string());
        merged.insert(r.id().to_string(), r);
    }

    if let Some(ref user_rules) = user_config.rules {
        for r in user_rules {
            let id = r.id().to_string();
            if !r.is_enabled() {
                merged.remove(&id);
            } else {
                if !merged.contains_key(&id) {
                    order.push(id.clone());
                }
                merged.insert(id, r.clone());
            }
        }
    }

    let effective_rules: Vec<GuardrailRule> = order
        .into_iter()
        .filter_map(|id| merged.remove(&id))
        .filter(|r| r.is_enabled())
        .collect();

    let mut_cfg = user_config.mutation.unwrap_or_default();
    let config = AssayConfig {
        version: Some(user_config.version.unwrap_or(1)),
        preset: Some(preset),
        ignore: Some(user_config.ignore.unwrap_or_default()),
        entrypoints: Some(user_config.entrypoints.unwrap_or_default()),
        critical_paths: Some(user_config.critical_paths.unwrap_or_else(|| {
            vec![
                "**/auth/**".to_string(),
                "**/billing/**".to_string(),
                "**/payments/**".to_string(),
                "**/migrations/**".to_string(),
            ]
        })),
        test_command: user_config
            .test_command
            .or_else(|| detect_test_command(repo_root)),
        fail_on: Some(user_config.fail_on.unwrap_or(Severity::High)),
        rules: Some(effective_rules.clone()),
        mutation: Some(MutationConfig {
            max_mutants: Some(mut_cfg.max_mutants.unwrap_or(25)),
            timeout_ms: Some(mut_cfg.timeout_ms.unwrap_or(15000)),
            min_score: Some(mut_cfg.min_score.unwrap_or(70)),
            concurrency: mut_cfg.concurrency,
        }),
        llm: user_config.llm,
    };

    Ok(LoadedConfig {
        config,
        config_path: chosen_path,
        effective_rules,
    })
}

pub fn write_starter_config(
    target_dir: &Path,
    preset: &str,
    force: bool,
) -> Result<PathBuf, String> {
    let valid_preset = match preset {
        "minimal" | "recommended" | "strict" => preset,
        _ => {
            return Err(format!(
                "Invalid preset `{preset}` (expected minimal, recommended, or strict)"
            ));
        }
    };

    let out_path = target_dir.join(".assay.yml");
    if out_path.exists() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            out_path.display()
        ));
    }

    let detected_cmd = detect_test_command(target_dir).unwrap_or_else(|| "npm test".to_string());
    let content = format!(
        r#"# Assay Verification & Comprehension Configuration
version: 1
preset: {valid_preset} # minimal | recommended | strict
failOn: high
testCommand: "{detected_cmd}"

ignore:
  - "**/generated/**"
  - "**/*.min.js"

entrypoints:
  - "src/**/index.*"
  - "src/**/main.*"
  - "src/routes/**"
  - "src/api/**"

mutation:
  maxMutants: 25
  timeoutMs: 15000
  minScore: 70

rules:
  # Example architectural boundary rule:
  # - id: arch/no-db-in-ui
  #   name: UI components must not import database repositories directly
  #   type: boundary
  #   severity: critical
  #   from: ["src/ui/**", "src/components/**"]
  #   disallow: ["src/db/**", "**/repositories/**"]
  #   remediation: Route UI data access through a service or API layer.
"#
    );

    fs::create_dir_all(target_dir)
        .map_err(|e| format!("Failed creating directory {}: {e}", target_dir.display()))?;
    fs::write(&out_path, content)
        .map_err(|e| format!("Failed writing {}: {e}", out_path.display()))?;
    Ok(out_path)
}

