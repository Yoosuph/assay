import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type {
  AstInvariantRule,
  BoundaryRule,
  DiffFile,
  FileAnalysis,
  FilePolicyRule,
  ForbidPatternRule,
  GuardrailRule,
  GuardrailViolation,
  RequirePatternRule,
} from "../types.js";
import { matchAnyGlob, normalizePath } from "../utils/glob.js";
import { extractFunctionSpans, parseTsSourceFile } from "./ast-analyzer.js";

function stripCommentsFromLine(line: string): string {
  // Strip // and # line comments while trying not to break URLs like https://
  return line.replace(/(^|[^:])\/\/.*$/, "$1").replace(/(^|\s)#.*$/, "$1");
}

function stripCommentsPreserveNewlines(content: string): string {
  return content
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\r\n]/g, " "))
    .split("\n")
    .map((line) => stripCommentsFromLine(line))
    .join("\n");
}

function getSnippet(lines: string[], lineNum: number): string {
  return (lines[lineNum - 1] ?? "").trim().slice(0, 140);
}

function evaluateBoundaryRule(
  rule: BoundaryRule,
  targetFiles: string[],
  repoAnalyses: Map<string, FileAnalysis>
): GuardrailViolation[] {
  const violations: GuardrailViolation[] = [];

  for (const rel of targetFiles) {
    if (!matchAnyGlob(rel, rule.from)) continue;
    if (rule.allow && rule.allow.length > 0 && matchAnyGlob(rel, rule.allow)) continue;

    const analysis = repoAnalyses.get(rel);
    if (!analysis) continue;

    for (const imp of analysis.imports) {
      const target = imp.resolvedPath ?? imp.specifier;
      const matchesDisallow =
        matchAnyGlob(target, rule.disallow) ||
        (imp.resolvedPath !== null && matchAnyGlob(imp.resolvedPath, rule.disallow)) ||
        matchAnyGlob(imp.specifier, rule.disallow);

      if (!matchesDisallow) continue;
      if (rule.allow && (matchAnyGlob(target, rule.allow) || matchAnyGlob(imp.specifier, rule.allow))) {
        continue;
      }

      violations.push({
        ruleId: rule.id,
        ruleName: rule.name,
        ruleType: rule.type,
        severity: rule.severity,
        file: rel,
        line: imp.line,
        message: `Architectural boundary violation: \`${rel}\` imports disallowed target \`${imp.specifier}\`${imp.resolvedPath ? ` (${imp.resolvedPath})` : ""}.`,
        snippet: `import ... from "${imp.specifier}"`,
        remediation: rule.remediation ?? `Route this interaction through an allowed boundary module instead of importing \`${imp.specifier}\` directly.`,
      });
    }
  }

  return violations;
}

function evaluateForbidPatternRule(
  rule: ForbidPatternRule,
  repoRoot: string,
  targetFiles: string[],
  diffLineFilter: Map<string, Set<number>> | null
): GuardrailViolation[] {
  const violations: GuardrailViolation[] = [];
  const isMultiline = Boolean(rule.multiline) || rule.pattern.includes("\\n") || rule.pattern.includes("[\\s\\S]");
  let regex: RegExp;
  try {
    regex = new RegExp(rule.pattern, isMultiline ? "gm" : undefined);
  } catch {
    return violations;
  }

  for (const rel of targetFiles) {
    if (!matchAnyGlob(rel, rule.files)) continue;
    if (rule.exclude && matchAnyGlob(rel, rule.exclude)) continue;

    let content: string;
    try {
      content = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const allowedLines = diffLineFilter?.get(rel);

    if (isMultiline) {
      const normalizedContent = content.replace(/\r\n/g, "\n");
      const searchable =
        rule.ignoreComments !== false
          ? stripCommentsPreserveNewlines(normalizedContent)
          : normalizedContent;

      // Precompute line start offsets for O(log N) / fast offset -> line conversion
      const lineStarts: number[] = [0];
      for (let idx = 0; idx < searchable.length; idx++) {
        if (searchable[idx] === "\n") lineStarts.push(idx + 1);
      }
      const lineAtOffset = (off: number): number => {
        let lo = 0;
        let hi = lineStarts.length - 1;
        while (lo <= hi) {
          const mid = (lo + hi) >>> 1;
          if (lineStarts[mid]! <= off) lo = mid + 1;
          else hi = mid - 1;
        }
        return Math.max(1, hi + 1);
      };

      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(searchable)) !== null) {
        if (match[0].length === 0) {
          regex.lastIndex += 1;
          continue;
        }
        const startLine = lineAtOffset(match.index);
        const endLine = lineAtOffset(match.index + match[0].length - 1);
        if (allowedLines && allowedLines.size > 0) {
          let touchesDiff = false;
          for (let ln = startLine; ln <= endLine; ln++) {
            if (allowedLines.has(ln)) {
              touchesDiff = true;
              break;
            }
          }
          if (!touchesDiff) continue;
        }
        const snippet = normalizedContent
          .slice(match.index, match.index + match[0].length)
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 140);
        violations.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleType: rule.type,
          severity: rule.severity,
          file: rel,
          line: startLine,
          message: rule.description ?? `Forbidden pattern matched (${rule.name}).`,
          snippet,
          remediation: rule.remediation,
        });
      }
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      if (allowedLines && allowedLines.size > 0 && !allowedLines.has(lineNum)) continue;

      const rawLine = lines[i]!;
      const testLine = rule.ignoreComments !== false ? stripCommentsFromLine(rawLine) : rawLine;
      if (!testLine.trim()) continue;

      if (regex.test(testLine)) {
        violations.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleType: rule.type,
          severity: rule.severity,
          file: rel,
          line: lineNum,
          message: rule.description ?? `Forbidden pattern matched (${rule.name}).`,
          snippet: rawLine.trim().slice(0, 140),
          remediation: rule.remediation,
        });
      }
    }
  }

  return violations;
}

function evaluateRequirePatternRule(
  rule: RequirePatternRule,
  repoRoot: string,
  targetFiles: string[],
  diffLineFilter: Map<string, Set<number>> | null
): GuardrailViolation[] {
  const violations: GuardrailViolation[] = [];
  let whenRegex: RegExp;
  let reqRegex: RegExp;
  try {
    whenRegex = new RegExp(rule.when);
    reqRegex = new RegExp(rule.require);
  } catch {
    return violations;
  }

  const scope = rule.scope ?? "function";

  for (const rel of targetFiles) {
    if (!matchAnyGlob(rel, rule.files)) continue;
    if (rule.exclude && matchAnyGlob(rel, rule.exclude)) continue;

    let content: string;
    try {
      content = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const allowedLines = diffLineFilter?.get(rel);

    if (scope === "file") {
      if (whenRegex.test(content) && !reqRegex.test(content)) {
        const triggerIdx = lines.findIndex((l) => whenRegex.test(stripCommentsFromLine(l)));
        const lineNum = triggerIdx >= 0 ? triggerIdx + 1 : 1;
        violations.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleType: rule.type,
          severity: rule.severity,
          file: rel,
          line: lineNum,
          message:
            rule.description ??
            `Invariant violated in \`${rel}\`: matched trigger \`${rule.when}\` without required guard \`${rule.require}\`.`,
          snippet: getSnippet(lines, lineNum),
          remediation: rule.remediation,
        });
      }
      continue;
    }

    if (scope === "line") {
      for (let i = 0; i < lines.length; i++) {
        const lineNum = i + 1;
        if (allowedLines && allowedLines.size > 0 && !allowedLines.has(lineNum)) continue;
        const clean = stripCommentsFromLine(lines[i]!);
        if (whenRegex.test(clean) && !reqRegex.test(clean)) {
          violations.push({
            ruleId: rule.id,
            ruleName: rule.name,
            ruleType: rule.type,
            severity: rule.severity,
            file: rel,
            line: lineNum,
            message: rule.description ?? `Line matched \`${rule.when}\` without required \`${rule.require}\`.`,
            snippet: lines[i]!.trim().slice(0, 140),
            remediation: rule.remediation,
          });
        }
      }
      continue;
    }

    // Function scope across TS/JS, Python, Go, and Rust
    const spans = extractFunctionSpans(rel, content);
    if (spans.length > 0) {
      for (const span of spans) {
        if (allowedLines && allowedLines.size > 0) {
          let touchesSpan = false;
          for (const ln of allowedLines) {
            if (ln >= span.startLine && ln <= span.endLine) {
              touchesSpan = true;
              break;
            }
          }
          if (!touchesSpan) continue;
        }
        const cleanSpanText = stripCommentsPreserveNewlines(span.text);
        if (whenRegex.test(cleanSpanText) && !reqRegex.test(cleanSpanText)) {
          violations.push({
            ruleId: rule.id,
            ruleName: rule.name,
            ruleType: rule.type,
            severity: rule.severity,
            file: rel,
            line: span.startLine,
            message:
              rule.description ??
              `Function \`${span.name}\` violates invariant "${rule.name}": triggers \`${rule.when}\` without \`${rule.require}\`.`,
            snippet: getSnippet(lines, span.startLine),
            remediation: rule.remediation,
          });
        }
      }
    } else {
      // Fallback to file scope for unsupported file extensions (e.g. .sql)
      const cleanContent = stripCommentsPreserveNewlines(content);
      if (whenRegex.test(cleanContent) && !reqRegex.test(cleanContent)) {
        const triggerIdx = lines.findIndex((l) => whenRegex.test(stripCommentsFromLine(l)));
        const lineNum = triggerIdx >= 0 ? triggerIdx + 1 : 1;
        violations.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleType: rule.type,
          severity: rule.severity,
          file: rel,
          line: lineNum,
          message: rule.description ?? `Invariant "${rule.name}" violated in \`${rel}\`.`,
          snippet: getSnippet(lines, lineNum),
          remediation: rule.remediation,
        });
      }
    }
  }

  return violations;
}

function evaluateAstInvariantRule(
  rule: AstInvariantRule,
  repoRoot: string,
  targetFiles: string[],
  diffLineFilter: Map<string, Set<number>> | null
): GuardrailViolation[] {
  const violations: GuardrailViolation[] = [];
  const fileGlobs = rule.files ?? ["**/*.{ts,tsx,js,jsx,mts,mjs}"];

  for (const rel of targetFiles) {
    if (!/\.[cm]?[jt]sx?$/.test(rel)) continue;
    if (!matchAnyGlob(rel, fileGlobs)) continue;
    if (rule.exclude && matchAnyGlob(rel, rule.exclude)) continue;

    let content: string;
    try {
      content = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const sf = parseTsSourceFile(rel, content);
    const allowedLines = diffLineFilter?.get(rel);

    const report = (node: ts.Node, message: string) => {
      const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      const lineNum = line + 1;
      if (allowedLines && allowedLines.size > 0 && !allowedLines.has(lineNum)) return;
      violations.push({
        ruleId: rule.id,
        ruleName: rule.name,
        ruleType: rule.type,
        severity: rule.severity,
        file: rel,
        line: lineNum,
        column: character + 1,
        message,
        snippet: getSnippet(lines, lineNum),
        remediation: rule.remediation,
      });
    };

    const visit = (node: ts.Node): void => {
      switch (rule.check) {
        case "no-empty-catch": {
          if (ts.isCatchClause(node)) {
            const stmts = node.block.statements;
            if (stmts.length === 0) {
              report(
                node,
                "Empty `catch` block silently swallows errors — failures become invisible in production."
              );
            }
          }
          break;
        }
        case "no-unchecked-env": {
          if (ts.isNonNullExpression(node)) {
            const txt = node.expression.getText(sf);
            if (txt.startsWith("process.env.") || txt.startsWith("process.env[")) {
              report(
                node,
                `Non-null assertion on \`${txt}!\` assumes the environment variable is always configured.`
              );
            }
          }
          break;
        }
        case "no-broad-type-assertion": {
          if (ts.isAsExpression(node)) {
            const typeTxt = node.type.getText(sf).trim();
            if (typeTxt === "any") {
              report(node, "Broad `as any` type assertion bypasses static type safety.");
            } else if (ts.isAsExpression(node.expression) && node.expression.type.getText(sf).trim() === "unknown") {
              report(
                node,
                `Double cast \`as unknown as ${typeTxt}\` bypasses TypeScript structural verification.`
              );
            }
          }
          break;
        }
        case "no-unbounded-loop": {
          if (ts.isWhileStatement(node) && node.expression.kind === ts.SyntaxKind.TrueKeyword) {
            const bodyTxt = node.statement.getText(sf);
            if (!/\b(?:max|limit|attempts|retries|deadline|timeout|count)\b/i.test(bodyTxt)) {
              report(
                node,
                "`while (true)` loop has no obvious retry cap or deadline variable — risk of infinite loop."
              );
            }
          }
          break;
        }
        case "no-floating-fetch-without-timeout": {
          if (ts.isCallExpression(node) && node.expression.getText(sf) === "fetch") {
            const optsArg = node.arguments[1];
            const optsTxt = optsArg ? optsArg.getText(sf) : "";
            if (!/\bsignal\b|\btimeout\b|AbortSignal|AbortController/.test(optsTxt)) {
              report(
                node,
                "`fetch()` called without an `AbortSignal` or timeout — upstream hang can stall the request indefinitely."
              );
            }
          }
          break;
        }
        case "no-console-in-prod": {
          if (
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.expression.getText(sf) === "console" &&
            node.expression.name.text === "log"
          ) {
            report(node, "`console.log` left in production source file.");
          }
          break;
        }
      }

      ts.forEachChild(node, visit);
    };

    visit(sf);
  }

  return violations;
}

function evaluateFilePolicyRule(
  rule: FilePolicyRule,
  diffFiles: DiffFile[]
): GuardrailViolation[] {
  const violations: GuardrailViolation[] = [];
  if (diffFiles.length === 0) return violations;

  const totalChangedLines = diffFiles.reduce((acc, f) => acc + f.additions + f.deletions, 0);

  if (rule.maxChangedLines !== undefined && totalChangedLines > rule.maxChangedLines) {
    violations.push({
      ruleId: rule.id,
      ruleName: rule.name,
      ruleType: rule.type,
      severity: rule.severity,
      file: diffFiles[0]!.path,
      line: 1,
      message: `Diff modifies ${totalChangedLines} lines (budget: ${rule.maxChangedLines}). Large AI-assisted diffs dramatically increase comprehension debt.`,
      remediation: rule.remediation,
    });
  }

  if (rule.maxChangedFiles !== undefined && diffFiles.length > rule.maxChangedFiles) {
    violations.push({
      ruleId: rule.id,
      ruleName: rule.name,
      ruleType: rule.type,
      severity: rule.severity,
      file: diffFiles[0]!.path,
      line: 1,
      message: `Diff touches ${diffFiles.length} files (budget: ${rule.maxChangedFiles}).`,
      remediation: rule.remediation,
    });
  }

  if (rule.sensitivePaths && rule.sensitivePaths.length > 0) {
    for (const df of diffFiles) {
      if (matchAnyGlob(df.path, rule.sensitivePaths)) {
        violations.push({
          ruleId: rule.id,
          ruleName: rule.name,
          ruleType: rule.type,
          severity: rule.severity,
          file: df.path,
          line: 1,
          message: `Sensitive path modified: \`${df.path}\` (+${df.additions}/-${df.deletions}). Requires explicit human verification.`,
          remediation: rule.remediation ?? "Ensure domain owner reviews invariants and runs adversarial tests.",
        });
      }
    }
  }

  if (rule.requireTestCoChange) {
    const touchedSources = diffFiles.filter(
      (d) => d.status !== "deleted" && matchAnyGlob(d.path, rule.requireTestCoChange!.sourceGlobs)
    );
    const touchedTests = diffFiles.filter((d) =>
      matchAnyGlob(d.path, rule.requireTestCoChange!.testGlobs)
    );
    if (touchedSources.length > 0 && touchedTests.length === 0) {
      violations.push({
        ruleId: rule.id,
        ruleName: rule.name,
        ruleType: rule.type,
        severity: rule.severity,
        file: touchedSources[0]!.path,
        line: 1,
        message: `Changed ${touchedSources.length} source file(s) without updating or adding tests.`,
        remediation: rule.remediation ?? "Add regression or edge-case tests verifying the new behavior.",
      });
    }
  }

  return violations;
}

export function evaluateGuardrails(opts: {
  repoRoot: string;
  rules: GuardrailRule[];
  targetFiles: string[];
  diffFiles: DiffFile[];
  repoAnalyses: Map<string, FileAnalysis>;
  scopeToDiffLines: boolean;
}): GuardrailViolation[] {
  const { repoRoot, rules, targetFiles, diffFiles, repoAnalyses, scopeToDiffLines } = opts;

  let diffLineFilter: Map<string, Set<number>> | null = null;
  if (scopeToDiffLines && diffFiles.length > 0) {
    diffLineFilter = new Map<string, Set<number>>();
    for (const df of diffFiles) {
      if (df.addedLineNumbers.size > 0) {
        diffLineFilter.set(normalizePath(df.path), df.addedLineNumbers);
      }
    }
  }

  const normalizedTargets = targetFiles.map(normalizePath);
  const violations: GuardrailViolation[] = [];

  for (const rule of rules) {
    if (rule.enabled === false) continue;
    switch (rule.type) {
      case "boundary":
        violations.push(...evaluateBoundaryRule(rule, normalizedTargets, repoAnalyses));
        break;
      case "forbid-pattern":
        violations.push(...evaluateForbidPatternRule(rule, repoRoot, normalizedTargets, diffLineFilter));
        break;
      case "require-pattern":
        violations.push(...evaluateRequirePatternRule(rule, repoRoot, normalizedTargets, diffLineFilter));
        break;
      case "ast-invariant":
        violations.push(...evaluateAstInvariantRule(rule, repoRoot, normalizedTargets, diffLineFilter));
        break;
      case "file-policy":
        violations.push(...evaluateFilePolicyRule(rule, diffFiles));
        break;
      case "api-contract":
        // Evaluated via dedicated API contract engine and merged in orchestrator
        break;
    }
  }

  // Deduplicate identical violations
  const seen = new Set<string>();
  return violations.filter((v) => {
    const key = `${v.ruleId}|${v.file}|${v.line}|${v.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
