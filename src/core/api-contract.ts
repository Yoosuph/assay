import fs from "node:fs";
import path from "node:path";
import type { ApiBreakage, DiffFile, SymbolInfo } from "../types.js";
import { getFileAtRef } from "../utils/git.js";
import { normalizePath } from "../utils/glob.js";
import { analyzeFileContent, isTestFilePath, loadPathAliases } from "./ast-analyzer.js";

/**
 * Compares exported symbols & signatures before (baseRef) and after (current working file)
 * to surface breaking API, type, barrel re-export, and route changes deterministically.
 */
export function detectApiBreakages(
  repoRoot: string,
  diffFiles: DiffFile[],
  baseRef: string | null,
  allFilesSet: Set<string>,
  opts: { allowReturnTypeChange?: boolean } = {}
): ApiBreakage[] {
  if (!baseRef) return [];

  const aliases = loadPathAliases(repoRoot, allFilesSet);
  const breakages: ApiBreakage[] = [];

  for (const df of diffFiles) {
    const rel = normalizePath(df.path);
    if (df.status === "added" || isTestFilePath(rel)) continue;
    if (!/\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$/.test(rel)) continue;

    const oldPath = df.oldPath ?? rel;
    const beforeContent = getFileAtRef(repoRoot, baseRef, oldPath);
    if (!beforeContent) continue;

    let afterContent = "";
    if (df.status !== "deleted") {
      try {
        afterContent = fs.readFileSync(path.join(repoRoot, rel), "utf8");
      } catch {
        continue;
      }
    }

    const beforeAnalysis = analyzeFileContent(oldPath, beforeContent, allFilesSet, aliases);
    const afterAnalysis =
      df.status === "deleted"
        ? { symbols: [] as SymbolInfo[] }
        : analyzeFileContent(rel, afterContent, allFilesSet, aliases);

    const beforeExports = new Map<string, SymbolInfo>();
    for (const sym of beforeAnalysis.symbols) {
      if (sym.exported) {
        beforeExports.set(`${sym.kind}:${sym.name}`, sym);
      }
    }

    const afterExports = new Map<string, SymbolInfo>();
    for (const sym of afterAnalysis.symbols) {
      if (sym.exported) {
        afterExports.set(`${sym.kind}:${sym.name}`, sym);
      }
    }

    for (const [key, beforeSym] of beforeExports.entries()) {
      const afterSym = afterExports.get(key);

      if (!afterSym) {
        breakages.push({
          file: rel,
          line: beforeSym.line,
          symbol: beforeSym.name,
          kind: "removed-export",
          severity: beforeSym.kind === "route" ? "critical" : "high",
          before: beforeSym.signature,
          after: "<removed>",
          message: `Exported ${beforeSym.kind} \`${beforeSym.name}\` was removed or un-exported (potential breaking change for downstream callers).`,
        });
        continue;
      }

      // Compare functions and methods parameter-by-parameter
      if (beforeSym.kind === "function" || beforeSym.kind === "method") {
        // 1. New required parameter added
        if (afterSym.params.length > beforeSym.params.length) {
          const addedParams = afterSym.params.slice(beforeSym.params.length);
          const addedRequired = addedParams.filter((p) => !p.optional && !p.hasDefault);
          if (addedRequired.length > 0) {
            breakages.push({
              file: rel,
              line: afterSym.line,
              symbol: afterSym.name,
              kind: "param-added-required",
              severity: "high",
              before: beforeSym.signature,
              after: afterSym.signature,
              message: `Added required parameter(s) (${addedRequired.map((p) => p.name).join(", ")}) to exported ${afterSym.kind} \`${afterSym.name}\`. Existing callers will break unless made optional or given defaults.`,
            });
          }
        }

        // 2. Parameter(s) removed (breaks callers passing positional arguments)
        if (afterSym.params.length < beforeSym.params.length) {
          const removedParams = beforeSym.params.slice(afterSym.params.length);
          breakages.push({
            file: rel,
            line: afterSym.line,
            symbol: afterSym.name,
            kind: "param-removed",
            severity: "high",
            before: beforeSym.signature,
            after: afterSym.signature,
            message: `Removed parameter(s) (${removedParams.map((p) => p.name).join(", ")}) from exported ${afterSym.kind} \`${afterSym.name}\`; callers still passing ${beforeSym.params.length} argument(s) may fail to compile or silently drop arguments.`,
          });
        }

        // 3. Existing parameter type or requiredness changed
        const sharedCount = Math.min(beforeSym.params.length, afterSym.params.length);
        for (let i = 0; i < sharedCount; i++) {
          const bp = beforeSym.params[i]!;
          const ap = afterSym.params[i]!;
          if (bp.optional && !ap.optional && !ap.hasDefault) {
            breakages.push({
              file: rel,
              line: afterSym.line,
              symbol: afterSym.name,
              kind: "param-added-required",
              severity: "high",
              before: `${bp.name}?: ${bp.type}`,
              after: `${ap.name}: ${ap.type}`,
              message: `Optional parameter \`${ap.name}\` of \`${afterSym.name}\` became required.`,
            });
          } else if (bp.type !== ap.type && bp.type !== "unknown" && ap.type !== "unknown") {
            breakages.push({
              file: rel,
              line: afterSym.line,
              symbol: afterSym.name,
              kind: "param-type-changed",
              severity: "high",
              before: `${bp.name}: ${bp.type}`,
              after: `${ap.name}: ${ap.type}`,
              message: `Parameter \`${ap.name}\` of \`${afterSym.name}\` changed type from \`${bp.type}\` to \`${ap.type}\`.`,
            });
          }
        }

        // 4. Return type changed
        if (
          !opts.allowReturnTypeChange &&
          beforeSym.returnType &&
          afterSym.returnType &&
          beforeSym.returnType !== afterSym.returnType
        ) {
          breakages.push({
            file: rel,
            line: afterSym.line,
            symbol: afterSym.name,
            kind: "return-type-changed",
            severity: "medium",
            before: beforeSym.returnType,
            after: afterSym.returnType,
            message: `Return type of \`${afterSym.name}\` changed from \`${beforeSym.returnType}\` to \`${afterSym.returnType}\`.`,
          });
        }
      } else if (beforeSym.kind === "interface" && beforeSym.interfaceMembers && afterSym.interfaceMembers) {
        // Structural TypeScript interface compatibility check:
        // Adding optional fields (`foo?: string`) is backwards-compatible!
        // Removing fields, changing field types, making optional fields required, or adding required fields is breaking.
        const beforeMap = new Map(beforeSym.interfaceMembers.map((m) => [m.name, m]));
        const afterMap = new Map(afterSym.interfaceMembers.map((m) => [m.name, m]));
        const issues: string[] = [];

        for (const [mName, bm] of beforeMap.entries()) {
          const am = afterMap.get(mName);
          if (!am) {
            issues.push(`removed member \`${mName}\``);
          } else if (bm.type !== am.type) {
            issues.push(`changed \`${mName}\` type (${bm.type} -> ${am.type})`);
          } else if (bm.optional && !am.optional) {
            issues.push(`made optional member \`${mName}\` required`);
          }
        }

        for (const [mName, am] of afterMap.entries()) {
          if (!beforeMap.has(mName) && !am.optional) {
            issues.push(`added required member \`${mName}: ${am.type}\``);
          }
        }

        if (issues.length > 0) {
          breakages.push({
            file: rel,
            line: afterSym.line,
            symbol: afterSym.name,
            kind: "signature-changed",
            severity: "high",
            before: beforeSym.signature,
            after: afterSym.signature,
            message: `Breaking change in exported interface \`${afterSym.name}\`: ${issues.join("; ")}.`,
          });
        }
      } else if (
        (beforeSym.kind === "interface" || beforeSym.kind === "type") &&
        beforeSym.signature !== afterSym.signature
      ) {
        breakages.push({
          file: rel,
          line: afterSym.line,
          symbol: afterSym.name,
          kind: "signature-changed",
          severity: "medium",
          before: beforeSym.signature,
          after: afterSym.signature,
          message: `Exported ${afterSym.kind} \`${afterSym.name}\` definition changed; verify backwards compatibility for consumers.`,
        });
      }
    }
  }

  return breakages;
}
