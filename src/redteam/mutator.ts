import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import ts from "typescript";
import type { DiffFile, Mutant, MutantResult, MutationReport } from "../types.js";
import { normalizePath } from "../utils/glob.js";
import { isTestFilePath, parseTsSourceFile } from "../core/ast-analyzer.js";

const BINARY_MUTATIONS: Partial<Record<ts.SyntaxKind, { op: string; replacement: string; label: string }>> = {
  [ts.SyntaxKind.LessThanToken]: { op: "boundary-lt-lte", replacement: "<=", label: "< -> <=" },
  [ts.SyntaxKind.LessThanEqualsToken]: { op: "boundary-lte-lt", replacement: "<", label: "<= -> <" },
  [ts.SyntaxKind.GreaterThanToken]: { op: "boundary-gt-gte", replacement: ">=", label: "> -> >=" },
  [ts.SyntaxKind.GreaterThanEqualsToken]: { op: "boundary-gte-gt", replacement: ">", label: ">= -> >" },
  [ts.SyntaxKind.EqualsEqualsEqualsToken]: { op: "equality-flip", replacement: "!==", label: "=== -> !==" },
  [ts.SyntaxKind.ExclamationEqualsEqualsToken]: { op: "equality-flip", replacement: "===", label: "!== -> ===" },
  [ts.SyntaxKind.AmpersandAmpersandToken]: { op: "logical-and-or", replacement: "||", label: "&& -> ||" },
  [ts.SyntaxKind.BarBarToken]: { op: "logical-or-and", replacement: "&&", label: "|| -> &&" },
  [ts.SyntaxKind.MinusToken]: { op: "arith-sub-add", replacement: "+", label: "- -> +" },
};

/**
 * Generates surgical single-point AST mutants scoped to modified lines in a TS/JS file.
 */
export function generateMutantsForFile(
  relPath: string,
  content: string,
  targetLines?: Set<number>,
  maxForFile = 12
): Mutant[] {
  const norm = normalizePath(relPath);
  if (isTestFilePath(norm) || !/\.[cm]?[jt]sx?$/.test(norm)) return [];

  const sf = parseTsSourceFile(norm, content);
  const mutants: Mutant[] = [];
  let seq = 0;

  const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;

  const pushMutant = (
    operator: string,
    description: string,
    startOffset: number,
    endOffset: number,
    mutated: string
  ) => {
    if (mutants.length >= maxForFile) return;
    const line = lineOf(startOffset);
    if (targetLines && targetLines.size > 0 && !targetLines.has(line)) return;
    const original = content.slice(startOffset, endOffset);
    if (original === mutated) return;
    seq += 1;
    mutants.push({
      id: `MUT-${path.basename(norm)}-${seq}`,
      file: norm,
      line,
      operator,
      description,
      original,
      mutated,
      startOffset,
      endOffset,
    });
  };

  const visit = (node: ts.Node): void => {
    if (mutants.length >= maxForFile) return;

    // Skip type annotations completely so mutants stay syntactically & type-valid
    if (
      ts.isTypeNode(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isTypeAliasDeclaration(node) ||
      ts.isImportDeclaration(node) ||
      ts.isExportDeclaration(node)
    ) {
      return;
    }

    // 1. Guard / Conditional bypass: `if (cond)` -> `if (false)` (exposes untested auth/validation guards)
    if (ts.isIfStatement(node)) {
      const cond = node.expression;
      const condStart = cond.getStart(sf);
      const condEnd = cond.getEnd();
      const condText = cond.getText(sf);
      if (condText !== "false" && condText !== "true") {
        pushMutant(
          "guard-bypass",
          `Bypass conditional branch \`if (${condText.slice(0, 40)})\` with \`if (false)\``,
          condStart,
          condEnd,
          "false"
        );
      }
    }

    // 2. Binary operator mutations (<, <=, >, >=, ===, !==, &&, ||, -, safe +, safe *)
    if (ts.isBinaryExpression(node)) {
      const spec = BINARY_MUTATIONS[node.operatorToken.kind];
      if (spec) {
        pushMutant(
          spec.op,
          `Mutate operator (${spec.label}) in \`${node.getText(sf).slice(0, 50)}\``,
          node.operatorToken.getStart(sf),
          node.operatorToken.getEnd(),
          spec.replacement
        );
      } else if (
        node.operatorToken.kind === ts.SyntaxKind.PlusToken ||
        node.operatorToken.kind === ts.SyntaxKind.AsteriskToken
      ) {
        const isStringy = (n: ts.Expression) =>
          ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateExpression(n);
        if (!isStringy(node.left) && !isStringy(node.right)) {
          const isPlus = node.operatorToken.kind === ts.SyntaxKind.PlusToken;
          pushMutant(
            isPlus ? "arith-add-sub" : "arith-mul-div",
            `Mutate arithmetic (${isPlus ? "+ -> -" : "* -> /"}) in \`${node.getText(sf).slice(0, 50)}\``,
            node.operatorToken.getStart(sf),
            node.operatorToken.getEnd(),
            isPlus ? "-" : "/"
          );
        }
      }

      // Nullish coalescing fallback drop: `a ?? b` -> `a`
      if (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
        pushMutant(
          "nullish-drop-fallback",
          `Drop nullish fallback \`${node.right.getText(sf).slice(0, 30)}\``,
          node.getStart(sf),
          node.getEnd(),
          node.left.getText(sf)
        );
      }
    }

    // 3. Boolean literal flips inside runtime expressions
    if (node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) {
      const flipped = node.kind === ts.SyntaxKind.TrueKeyword ? "false" : "true";
      pushMutant(
        "boolean-flip",
        `Flip boolean literal to \`${flipped}\``,
        node.getStart(sf),
        node.getEnd(),
        flipped
      );
    }

    // 4. Unary negation removal: `!expr` -> `expr`
    if (
      ts.isPrefixUnaryExpression(node) &&
      node.operator === ts.SyntaxKind.ExclamationToken
    ) {
      pushMutant(
        "negation-removal",
        `Remove logical negation \`!\` on \`${node.operand.getText(sf).slice(0, 40)}\``,
        node.getStart(sf),
        node.getEnd(),
        node.operand.getText(sf)
      );
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);
  return mutants;
}

const SANDBOX_SKIP = new Set([".git", ".assay-cache", "coverage"]);

function prepareSandbox(repoRoot: string): string {
  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-redteam-"));

  function copyTree(srcDir: string, dstDir: string): void {
    fs.mkdirSync(dstDir, { recursive: true });
    const entries = fs.readdirSync(srcDir, { withFileTypes: true });
    for (const entry of entries) {
      if (SANDBOX_SKIP.has(entry.name)) continue;
      const srcPath = path.join(srcDir, entry.name);
      const dstPath = path.join(dstDir, entry.name);

      // Symlink node_modules for instant sandbox setup without duplicating megabytes
      if (entry.name === "node_modules") {
        fs.symlinkSync(srcPath, dstPath, "dir");
        continue;
      }

      if (entry.isSymbolicLink()) {
        const target = fs.readlinkSync(srcPath);
        fs.symlinkSync(target, dstPath);
      } else if (entry.isDirectory()) {
        copyTree(srcPath, dstPath);
      } else if (entry.isFile()) {
        fs.copyFileSync(srcPath, dstPath);
      }
    }
  }

  copyTree(repoRoot, sandboxDir);
  return sandboxDir;
}

function executeTestCommand(
  command: string,
  cwd: string,
  timeoutMs: number
): { exitCode: number | null; timedOut: boolean; durationMs: number; output: string } {
  const start = Date.now();
  const res = spawnSync(command, {
    cwd,
    shell: true,
    timeout: timeoutMs,
    encoding: "utf8",
    env: {
      ...process.env,
      CI: "true",
      ASSAY_MUTATION_RUN: "1",
    },
    maxBuffer: 10 * 1024 * 1024,
  });

  const durationMs = Date.now() - start;
  const timedOut = Boolean(res.error && (res.error as NodeJS.ErrnoException).code === "ETIMEDOUT");
  const output = `${res.stdout ?? ""}\n${res.stderr ?? ""}`.trim();
  return {
    exitCode: res.status,
    timedOut,
    durationMs,
    output,
  };
}

export function runMutationTesting(opts: {
  repoRoot: string;
  diffFiles: DiffFile[];
  targetFiles: string[];
  testCommand?: string;
  maxMutants?: number;
  timeoutMs?: number;
  scopeToDiffLines: boolean;
}): MutationReport {
  const testCommand = opts.testCommand;
  const maxMutants = opts.maxMutants ?? 20;
  const timeoutMs = opts.timeoutMs ?? 15000;

  if (!testCommand) {
    return {
      testCommand: "",
      totalMutants: 0,
      killed: 0,
      survived: 0,
      timedOut: 0,
      errored: 0,
      mutationScore: 0,
      results: [],
      probes: [],
      skippedReason: "No test command configured or detected. Pass `--test-cmd` or set `testCommand` in `.assay.yml`.",
    };
  }

  const diffLineMap = new Map<string, Set<number>>();
  if (opts.scopeToDiffLines) {
    for (const df of opts.diffFiles) {
      diffLineMap.set(normalizePath(df.path), df.addedLineNumbers);
    }
  }

  // Collect mutants across target files up to maxMutants
  const allMutants: Mutant[] = [];
  const originalContents = new Map<string, string>();

  for (const rawRel of opts.targetFiles) {
    if (allMutants.length >= maxMutants) break;
    const rel = normalizePath(rawRel);
    if (isTestFilePath(rel) || !/\.[cm]?[jt]sx?$/.test(rel)) continue;

    let content: string;
    try {
      content = fs.readFileSync(path.join(opts.repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const remaining = maxMutants - allMutants.length;
    const fileMutants = generateMutantsForFile(
      rel,
      content,
      opts.scopeToDiffLines ? diffLineMap.get(rel) : undefined,
      Math.min(remaining, 10)
    );
    if (fileMutants.length > 0) {
      originalContents.set(rel, content);
      allMutants.push(...fileMutants);
    }
  }

  if (allMutants.length === 0) {
    return {
      testCommand,
      totalMutants: 0,
      killed: 0,
      survived: 0,
      timedOut: 0,
      errored: 0,
      mutationScore: 100,
      results: [],
      probes: [],
      skippedReason: "No mutable TypeScript/JavaScript expressions found in target scope.",
    };
  }

  const sandboxDir = prepareSandbox(opts.repoRoot);
  const results: MutantResult[] = [];

  try {
    // Verify baseline tests pass in sandbox before running mutants
    const baseline = executeTestCommand(testCommand, sandboxDir, timeoutMs * 2);
    if (baseline.timedOut || baseline.exitCode !== 0) {
      return {
        testCommand,
        totalMutants: allMutants.length,
        killed: 0,
        survived: 0,
        timedOut: 0,
        errored: allMutants.length,
        mutationScore: 0,
        results: [],
        probes: [],
        skippedReason: `Baseline test suite failed before mutation testing (exit ${baseline.exitCode ?? "timeout"}): ${baseline.output.slice(0, 300)}`,
      };
    }

    for (const mutant of allMutants) {
      const orig = originalContents.get(mutant.file);
      if (orig === undefined) continue;
      const sandboxFile = path.join(sandboxDir, mutant.file);
      const mutatedContent =
        orig.slice(0, mutant.startOffset) + mutant.mutated + orig.slice(mutant.endOffset);

      fs.writeFileSync(sandboxFile, mutatedContent, "utf8");
      try {
        const run = executeTestCommand(testCommand, sandboxDir, timeoutMs);
        let status: MutantResult["status"];
        if (run.timedOut) {
          status = "timeout";
        } else if (run.exitCode === 0) {
          status = "survived";
        } else {
          status = "killed";
        }
        results.push({
          mutant,
          status,
          durationMs: run.durationMs,
          outputSnippet: status === "survived" ? undefined : run.output.slice(0, 240),
        });
      } finally {
        // Restore original file in sandbox immediately
        fs.writeFileSync(sandboxFile, orig, "utf8");
      }
    }
  } finally {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  }

  const killed = results.filter((r) => r.status === "killed").length;
  const survived = results.filter((r) => r.status === "survived").length;
  const timedOut = results.filter((r) => r.status === "timeout").length;
  const errored = results.filter((r) => r.status === "error").length;
  const effectiveKilled = killed + timedOut;
  const denominator = effectiveKilled + survived;
  const mutationScore = denominator === 0 ? 100 : Math.round((effectiveKilled / denominator) * 100);

  return {
    testCommand,
    totalMutants: results.length,
    killed,
    survived,
    timedOut,
    errored,
    mutationScore,
    results,
    probes: [],
  };
}
