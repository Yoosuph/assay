import fs from "node:fs";
import path from "node:path";
import type {
  AssumptionFinding,
  DiffFile,
  GuardrailViolation,
  SuppressionEntry,
} from "../types.js";
import { normalizePath } from "../utils/glob.js";

// Matches:
//   // assay-ignore rule-a, rule-b: optional reason
//   // assay-ignore-next-line rule-a -- optional reason
//   # assay-ignore: wildcard reason
const IGNORE_COMMENT_RE =
  /(?:\/\/|#|\/\*+)\s*assay-ignore(?:-next-line)?(?:\s+([A-Za-z0-9_./*,-]+(?:\s*,\s*[A-Za-z0-9_./*-]+)*))?(?:\s*(?::|--|-)\s*(.*?))?(?:\*\/)?\s*$/;

function parseDirective(lineText: string): { ruleIds: string[]; reason: string; isInlineCode: boolean } | null {
  const m = lineText.match(IGNORE_COMMENT_RE);
  if (!m || m.index === undefined) return null;

  const prefixBeforeComment = lineText.slice(0, m.index).trim();
  const isInlineCode = prefixBeforeComment.length > 0;
  const rawTargets = (m[1] ?? "").trim();
  const rawReason = (m[2] ?? "").trim();

  const ruleIds = rawTargets
    ? rawTargets
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : ["*"];

  return {
    ruleIds: ruleIds.length > 0 ? ruleIds : ["*"],
    reason: rawReason,
    isInlineCode,
  };
}

export function collectFileSuppressions(
  repoRoot: string,
  targetFiles: string[],
  diffFiles: DiffFile[]
): SuppressionEntry[] {
  const addedMap = new Map<string, Set<number>>();
  for (const df of diffFiles) {
    addedMap.set(normalizePath(df.path), df.addedLineNumbers);
  }

  const entries: SuppressionEntry[] = [];

  for (const rawRel of targetFiles) {
    const rel = normalizePath(rawRel);
    let content: string;
    try {
      content = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const addedLines = addedMap.get(rel);

    for (let i = 0; i < lines.length; i++) {
      const parsed = parseDirective(lines[i]!);
      if (!parsed) continue;

      const lineNum = i + 1;
      let targetLine = lineNum;

      if (!parsed.isInlineCode) {
        // Look ahead to next non-empty, non-comment line
        for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
          const nextTrim = lines[j]!.trim();
          if (
            !nextTrim ||
            nextTrim.startsWith("//") ||
            nextTrim.startsWith("#") ||
            nextTrim.startsWith("/*") ||
            nextTrim.startsWith("*")
          ) {
            continue;
          }
          targetLine = j + 1;
          break;
        }
      }

      entries.push({
        file: rel,
        line: lineNum,
        targetLine,
        ruleIds: parsed.ruleIds,
        reason: parsed.reason,
        isNewInDiff: addedLines ? addedLines.has(lineNum) : false,
        matchedCount: 0,
      });
    }
  }

  return entries;
}

function ruleMatches(suppressedTargets: string[], actualId: string, shortAlias?: string): boolean {
  for (const target of suppressedTargets) {
    if (target === "*" || target === "all") return true;
    if (target === actualId) return true;
    if (shortAlias && target === shortAlias) return true;
    // Allow shorthand e.g. `no-empty-catch` matching `assay/no-empty-catch`
    if (actualId.endsWith(`/${target}`)) return true;
  }
  return false;
}

export function applySuppressions(params: {
  guardrails: GuardrailViolation[];
  assumptions: AssumptionFinding[];
  suppressions: SuppressionEntry[];
}): {
  guardrails: GuardrailViolation[];
  assumptions: AssumptionFinding[];
  suppressions: SuppressionEntry[];
  suppressedCount: number;
} {
  const { suppressions } = params;
  if (suppressions.length === 0) {
    return {
      guardrails: params.guardrails,
      assumptions: params.assumptions,
      suppressions: [],
      suppressedCount: 0,
    };
  }

  const byFile = new Map<string, SuppressionEntry[]>();
  for (const s of suppressions) {
    const list = byFile.get(s.file) ?? [];
    list.push(s);
    byFile.set(s.file, list);
  }

  let suppressedCount = 0;

  const filteredGuardrails = params.guardrails.filter((v) => {
    const candidates = byFile.get(normalizePath(v.file));
    if (!candidates) return true;
    for (const s of candidates) {
      if (
        (v.line === s.line || v.line === s.targetLine) &&
        ruleMatches(s.ruleIds, v.ruleId)
      ) {
        s.matchedCount += 1;
        suppressedCount += 1;
        return false;
      }
    }
    return true;
  });

  const filteredAssumptions = params.assumptions.filter((a) => {
    const candidates = byFile.get(normalizePath(a.file));
    if (!candidates) return true;
    for (const s of candidates) {
      if (
        (a.line === s.line || a.line === s.targetLine) &&
        ruleMatches(s.ruleIds, `assay/assumption/${a.category}`, "assumptions")
      ) {
        s.matchedCount += 1;
        suppressedCount += 1;
        return false;
      }
    }
    return true;
  });

  return {
    guardrails: filteredGuardrails,
    assumptions: filteredAssumptions,
    suppressions,
    suppressedCount,
  };
}
