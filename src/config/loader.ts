import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { AssayConfig, GuardrailRule, Severity } from "../types.js";

const CONFIG_CANDIDATES = [".assay.yml", ".assay.yaml", "assay.config.yml", "assay.config.yaml"];

export function getPresetRules(preset: AssayConfig["preset"] = "recommended"): GuardrailRule[] {
  const core: GuardrailRule[] = [
    {
      id: "assay/no-empty-catch",
      name: "No silent catch blocks",
      type: "ast-invariant",
      check: "no-empty-catch",
      severity: "high",
      files: ["**/*.{ts,tsx,js,jsx,mts,mjs}"],
      exclude: ["**/*.test.*", "**/*.spec.*", "**/tests/**"],
      remediation: "Log, rethrow, or explicitly handle the error with a documented fallback instead of swallowing it.",
    },
    {
      id: "assay/no-hardcoded-secrets",
      name: "No hardcoded secrets or default secret fallbacks",
      type: "forbid-pattern",
      severity: "critical",
      files: ["**/*.{ts,tsx,js,jsx,py,go,rs,yml,yaml,env}"],
      exclude: ["**/*.test.*", "**/*.spec.*", "**/tests/**", "**/examples/**"],
      pattern:
        "(?:(?:api[_-]?key|secret|private[_-]?key|jwt[_-]?secret|password)\\s*[:=]\\s*['\"][A-Za-z0-9_\\-./+=]{12,}['\"]|process\\.env\\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*\\s*(?:\\|\\||\\?\\?)\\s*['\"][^'\"]+['\"])",
      ignoreComments: true,
      remediation: "Fail fast on missing secret environment variables instead of falling back to hardcoded values.",
    },
    {
      id: "assay/no-raw-sql-interpolation",
      name: "No string interpolation in SQL queries",
      type: "forbid-pattern",
      severity: "critical",
      files: ["**/*.{ts,tsx,js,jsx,py,go,rs}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      pattern:
        "(?:`\\s*(?:SELECT|INSERT|UPDATE|DELETE)\\b[^`]*\\$\\{[^}]+\\}|f['\"]{1,3}\\s*(?:SELECT|INSERT|UPDATE|DELETE)\\b[^'\"]*\\{[^}]+\\}|format!\\(\\s*\"\\s*(?:SELECT|INSERT|UPDATE|DELETE)\\b[^\"]*\\{|(?:SELECT|INSERT|UPDATE|DELETE)\\b[^\\n]*\\+\\s*[a-zA-Z_$])",
      ignoreComments: true,
      multiline: true,
      remediation: "Use parameterized queries ($1, ?, or ORM bindings) to prevent SQL injection.",
    },
    {
      id: "assay/no-eval-or-unsafe-exec",
      name: "No eval() or dynamic Function()",
      type: "forbid-pattern",
      severity: "critical",
      files: ["**/*.{ts,tsx,js,jsx}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      pattern: "\\b(?:eval\\s*\\(|new\\s+Function\\s*\\()",
      ignoreComments: true,
      remediation: "Avoid executing arbitrary strings as code; use structured parsers or safe dispatch maps.",
    },
  ];

  if (preset === "minimal") {
    return core;
  }

  const recommended: GuardrailRule[] = [
    ...core,
    {
      id: "assay/no-floating-fetch-timeout",
      name: "External HTTP calls must set a timeout or AbortSignal",
      type: "ast-invariant",
      check: "no-floating-fetch-without-timeout",
      severity: "medium",
      files: ["**/*.{ts,tsx,js,jsx}"],
      exclude: ["**/*.test.*", "**/*.spec.*", "**/tests/**"],
      remediation: "Pass `signal: AbortSignal.timeout(...)` or a bounded timeout option so upstream stalls cannot hang workers.",
    },
    {
      id: "assay/no-broad-type-assertion",
      name: "Avoid double type assertions (`as unknown as` / `as any`)",
      type: "ast-invariant",
      check: "no-broad-type-assertion",
      severity: "medium",
      files: ["**/*.{ts,tsx,mts}"],
      exclude: ["**/*.test.*", "**/*.spec.*", "**/tests/**"],
      remediation: "Validate external/unknown data at runtime with a type guard or schema parser instead of silencing the compiler.",
    },
    {
      id: "assay/no-ts-suppression",
      name: "Avoid @ts-ignore / @ts-nocheck suppressions",
      type: "forbid-pattern",
      severity: "medium",
      files: ["**/*.{ts,tsx,mts}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      pattern: "@ts-(?:ignore|nocheck)\\b",
      ignoreComments: false,
      remediation: "Fix the underlying type error or use `@ts-expect-error` with an explicit justification.",
    },
    {
      id: "assay/no-insecure-tls",
      name: "Never disable TLS certificate verification",
      type: "forbid-pattern",
      severity: "critical",
      files: ["**/*.{ts,tsx,js,jsx,py,go,rs}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      pattern: "(?:rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_UNAUTHORIZED\\s*=\\s*['\"]?0|verify\\s*=\\s*False|InsecureSkipVerify\\s*:\\s*true|danger_accept_invalid_certs\\s*\\(\\s*true)",
      ignoreComments: true,
      remediation: "Keep TLS certificate verification enabled in all non-test environments.",
    },
    {
      id: "assay/diff-comprehension-budget",
      name: "Diff size comprehension budget",
      type: "file-policy",
      severity: "medium",
      maxChangedLines: 600,
      maxChangedFiles: 20,
      remediation: "Split large AI-assisted changes into smaller, independently verifiable PRs so reviewers maintain a mental model.",
    },
  ];

  if (preset === "recommended") {
    return recommended;
  }

  // strict preset
  return [
    ...recommended,
    {
      id: "assay/no-unchecked-env",
      name: "Do not assert process.env with non-null `!`",
      type: "ast-invariant",
      check: "no-unchecked-env",
      severity: "high",
      files: ["**/*.{ts,tsx,mts}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      remediation: "Validate environment variables explicitly on startup and throw a clear error if missing.",
    },
    {
      id: "assay/no-unbounded-loop",
      name: "Avoid unbounded while(true) loops without explicit cap",
      type: "ast-invariant",
      check: "no-unbounded-loop",
      severity: "medium",
      files: ["**/*.{ts,tsx,js,jsx}"],
      exclude: ["**/*.test.*", "**/*.spec.*"],
      remediation: "Bound retries and polling loops with a maximum attempt counter or deadline.",
    },
    {
      id: "assay/no-console-in-prod",
      name: "Avoid raw console.log in production source",
      type: "ast-invariant",
      check: "no-console-in-prod",
      severity: "low",
      files: ["src/**/*.{ts,tsx,js,jsx}"],
      exclude: ["**/*.test.*", "**/*.spec.*", "**/cli.ts"],
      remediation: "Use a structured logger instead of `console.log`.",
    },
  ];
}

export function loadConfig(repoRoot: string, explicitConfigPath?: string): {
  config: AssayConfig;
  configPath: string | null;
  effectiveRules: GuardrailRule[];
} {
  let chosenPath: string | null = null;
  if (explicitConfigPath) {
    const resolved = path.isAbsolute(explicitConfigPath)
      ? explicitConfigPath
      : path.join(repoRoot, explicitConfigPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Assay config file not found: ${resolved}`);
    }
    chosenPath = resolved;
  } else {
    for (const candidate of CONFIG_CANDIDATES) {
      const full = path.join(repoRoot, candidate);
      if (fs.existsSync(full)) {
        chosenPath = full;
        break;
      }
    }
  }

  let userConfig: AssayConfig = {};
  if (chosenPath) {
    const raw = fs.readFileSync(chosenPath, "utf8");
    const parsed = YAML.parse(raw) as AssayConfig | null;
    if (parsed && typeof parsed === "object") {
      userConfig = parsed;
    }
  }

  const preset = userConfig.preset ?? "recommended";
  const presetRules = getPresetRules(preset);
  const userRules = userConfig.rules ?? [];

  // Merge user rules with preset rules (user rule with same id overrides preset)
  const mergedMap = new Map<string, GuardrailRule>();
  for (const r of presetRules) {
    mergedMap.set(r.id, r);
  }
  for (const r of userRules) {
    if (r.enabled === false) {
      mergedMap.delete(r.id);
    } else {
      mergedMap.set(r.id, r);
    }
  }

  const effectiveRules = Array.from(mergedMap.values()).filter((r) => r.enabled !== false);

  const config: AssayConfig = {
    version: userConfig.version ?? 1,
    preset,
    ignore: userConfig.ignore ?? [],
    entrypoints: userConfig.entrypoints ?? [],
    criticalPaths: userConfig.criticalPaths ?? ["**/auth/**", "**/billing/**", "**/payments/**", "**/migrations/**"],
    testCommand: userConfig.testCommand ?? detectTestCommand(repoRoot),
    failOn: userConfig.failOn ?? "high",
    rules: effectiveRules,
    mutation: {
      maxMutants: userConfig.mutation?.maxMutants ?? 25,
      timeoutMs: userConfig.mutation?.timeoutMs ?? 15000,
      minScore: userConfig.mutation?.minScore ?? 70,
    },
    llm: userConfig.llm,
  };

  return { config, configPath: chosenPath, effectiveRules };
}

export function detectTestCommand(repoRoot: string): string | undefined {
  const pkgPath = path.join(repoRoot, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        scripts?: Record<string, string>;
      };
      if (pkg.scripts?.test && !pkg.scripts.test.includes("no test specified")) {
        return "npm test";
      }
    } catch {
      // ignore invalid package.json
    }
  }
  if (fs.existsSync(path.join(repoRoot, "pytest.ini")) || fs.existsSync(path.join(repoRoot, "pyproject.toml"))) {
    return "pytest";
  }
  if (fs.existsSync(path.join(repoRoot, "go.mod"))) {
    return "go test ./...";
  }
  if (fs.existsSync(path.join(repoRoot, "Cargo.toml"))) {
    return "cargo test";
  }
  return undefined;
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function severityMeetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}
