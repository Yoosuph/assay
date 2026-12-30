import type {
  BlastRadiusEdge,
  BlastRadiusNode,
  BlastRadiusReport,
  CircularTestWarning,
  DiffFile,
  FileAnalysis,
  SideEffectCategory,
} from "../types.js";
import { matchAnyGlob, normalizePath } from "../utils/glob.js";
import { isTestFilePath } from "./ast-analyzer.js";

/**
 * Computes reverse-dependency blast radius, touched side effects,
 * impacted entrypoints, and circular-testing risks for a set of diffed files.
 */
export function computeBlastRadius(
  diffFiles: DiffFile[],
  repoAnalyses: Map<string, FileAnalysis>,
  opts: { entrypoints?: string[] } = {}
): BlastRadiusReport {
  const changedSet = new Set(diffFiles.map((d) => normalizePath(d.path)));

  // Build reverse dependency map: target -> set of files that import target
  const reverseDeps = new Map<string, Set<string>>();
  for (const [file, analysis] of repoAnalyses.entries()) {
    for (const imp of analysis.imports) {
      if (!imp.resolvedPath) continue;
      let dependents = reverseDeps.get(imp.resolvedPath);
      if (!dependents) {
        dependents = new Set<string>();
        reverseDeps.set(imp.resolvedPath, dependents);
      }
      dependents.add(file);
    }
  }

  // BFS from changed files outward through reverse dependencies
  const depthMap = new Map<string, number>();
  const edges: BlastRadiusEdge[] = [];
  const edgeKeys = new Set<string>();
  const queue: Array<{ file: string; depth: number }> = [];

  for (const changed of changedSet) {
    depthMap.set(changed, 0);
    queue.push({ file: changed, depth: 0 });
  }

  while (queue.length > 0) {
    const current = queue.shift()!;
    if (current.depth >= 6) continue; // cap traversal depth for readability
    const dependents = reverseDeps.get(current.file);
    if (!dependents) continue;

    for (const dep of dependents) {
      const edgeKey = `${dep}->${current.file}`;
      if (!edgeKeys.has(edgeKey)) {
        edgeKeys.add(edgeKey);
        edges.push({ from: dep, to: current.file });
      }
      if (!depthMap.has(dep)) {
        depthMap.set(dep, current.depth + 1);
        queue.push({ file: dep, depth: current.depth + 1 });
      }
    }
  }

  const directDependents: string[] = [];
  const transitiveDependents: string[] = [];
  const impactedEntrypoints: string[] = [];
  const nodes: BlastRadiusNode[] = [];

  for (const [file, depth] of depthMap.entries()) {
    const analysis = repoAnalyses.get(file);
    const isTest = analysis?.isTestFile ?? isTestFilePath(file);
    const isEntry =
      Boolean(analysis?.isEntrypoint) ||
      Boolean(opts.entrypoints && opts.entrypoints.length > 0 && matchAnyGlob(file, opts.entrypoints));

    const role: BlastRadiusNode["role"] =
      depth === 0 ? "changed" : depth === 1 ? "direct-dependent" : "transitive-dependent";

    if (depth === 1 && !isTest) directDependents.push(file);
    if (depth >= 2 && !isTest) transitiveDependents.push(file);
    if (isEntry && !isTest) impactedEntrypoints.push(file);

    nodes.push({
      file,
      role,
      depth,
      isEntrypoint: isEntry,
      isTestFile: isTest,
      sideEffects: analysis?.sideEffects ?? [],
    });
  }

  // Aggregate touched side effects across changed files
  const touchedSideEffects: Record<SideEffectCategory, string[]> = {
    database: [],
    network: [],
    auth: [],
    filesystem: [],
    "env-config": [],
    "crypto-security": [],
    "queue-events": [],
    "schema-migration": [],
    "money-billing": [],
    "process-exec": [],
  };

  for (const df of diffFiles) {
    const analysis = repoAnalyses.get(normalizePath(df.path));
    if (!analysis || analysis.isTestFile) continue;
    for (const se of analysis.sideEffects) {
      touchedSideEffects[se].push(analysis.path);
    }
  }

  // Detect Circular Testing & Weakened Test Risks
  const circularTestWarnings: CircularTestWarning[] = [];
  const changedProdFiles = diffFiles.filter(
    (d) => d.status !== "deleted" && !isTestFilePath(d.path) && /\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$/.test(d.path)
  );
  const changedTestFiles = diffFiles.filter((d) => isTestFilePath(d.path));

  // 1. Check for deleted assertions or skipped tests in modified test files
  for (const tf of changedTestFiles) {
    let removedAssertions = 0;
    let addedAssertions = 0;
    let addedSkips = 0;

    for (const hunk of tf.hunks) {
      for (const line of hunk.lines) {
        const isAssertion = /\b(?:expect|assert|assertEquals|assertThrows|should|toEqual|toBe|toThrow|toHaveBeenCalled)\s*\(/.test(
          line.content
        );
        if (line.type === "remove" && isAssertion) removedAssertions += 1;
        if (line.type === "add" && isAssertion) addedAssertions += 1;
        if (
          line.type === "add" &&
          /\b(?:it\.skip|test\.skip|describe\.skip|xit|xdescribe|@pytest\.mark\.skip|t\.Skip)\b/.test(
            line.content
          )
        ) {
          addedSkips += 1;
        }
      }
    }

    if (removedAssertions > 0 && removedAssertions > addedAssertions) {
      circularTestWarnings.push({
        severity: "high",
        kind: "deleted-assertions",
        file: tf.path,
        message: `Removed ${removedAssertions} assertion(s) while adding only ${addedAssertions} — verify existing guarantees were not weakened to make the diff pass.`,
      });
    }

    if (addedSkips > 0) {
      circularTestWarnings.push({
        severity: "high",
        kind: "skipped-tests",
        file: tf.path,
        message: `Added ${addedSkips} skipped test(s) (.skip / xit) in this diff.`,
      });
    }
  }

  // 2. Check if prod files changed with zero untouched regression test dependents
  for (const pf of changedProdFiles) {
    const norm = normalizePath(pf.path);
    const dependents = reverseDeps.get(norm) ?? new Set<string>();
    const allTestDependents = Array.from(dependents).filter((d) => isTestFilePath(d));
    const untouchedTests = allTestDependents.filter((t) => !changedSet.has(t));
    const coChangedTests = allTestDependents.filter((t) => changedSet.has(t));

    if (coChangedTests.length > 0 && untouchedTests.length === 0 && pf.additions >= 10) {
      circularTestWarnings.push({
        severity: "medium",
        kind: "co-changed-without-baseline",
        file: norm,
        message: `Implementation and its only test file(s) (${coChangedTests.join(", ")}) were modified together with no untouched regression test coverage. Run adversarial mutation testing (\`assay redteam\`) to break circular verification.`,
      });
    } else if (allTestDependents.length === 0 && changedTestFiles.length === 0 && pf.additions >= 15) {
      circularTestWarnings.push({
        severity: "medium",
        kind: "untested-production-change",
        file: norm,
        message: `Modified ${pf.additions} lines in production code with no test files importing this module or changed in this diff.`,
      });
    }
  }

  const totalAdditions = diffFiles.reduce((acc, f) => acc + f.additions, 0);
  const totalDeletions = diffFiles.reduce((acc, f) => acc + f.deletions, 0);

  return {
    changedFiles: Array.from(changedSet).sort(),
    directDependents: directDependents.sort(),
    transitiveDependents: transitiveDependents.sort(),
    impactedEntrypoints: impactedEntrypoints.sort(),
    touchedSideEffects,
    nodes: nodes.sort((a, b) => a.depth - b.depth || a.file.localeCompare(b.file)),
    edges,
    circularTestWarnings,
    totalAdditions,
    totalDeletions,
  };
}
