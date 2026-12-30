import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import ts from "typescript";
import type { DiffFile, FileAnalysis, Mutant, MutantResult, MutationReport } from "../types.js";
import { normalizePath } from "../utils/glob.js";
import { isTestFilePath, parseTsSourceFile } from "../core/ast-analyzer.js";

const MUTABLE_EXT_RE = /\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$/;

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
function generateTsMutants(
  norm: string,
  content: string,
  targetLines?: Set<number>,
  maxForFile = 12
): Mutant[] {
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

    if (
      ts.isTypeNode(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isTypeAliasDeclaration(node) ||
      ts.isImportDeclaration(node) ||
      ts.isExportDeclaration(node)
    ) {
      return;
    }

    // 1. Guard / Conditional bypass: `if (cond)` -> `if (false)`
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

      if (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
        // Avoid equivalent defensive mutants on truthy-guarded regex capture groups (e.g. `if (!match) return; match[1] ?? ""`)
        let isEquivalentIndexFallback = false;
        if (ts.isElementAccessExpression(node.left) && ts.isNumericLiteral(node.left.argumentExpression)) {
          const arrName = node.left.expression.getText(sf);
          let cur: ts.Node | undefined = node.parent;
          while (cur && !ts.isFunctionLike(cur)) {
            if (ts.isBlock(cur)) {
              for (const stmt of cur.statements) {
                if (stmt.pos >= node.pos) break;
                if (ts.isIfStatement(stmt) && stmt.expression.getText(sf).includes(`!${arrName}`)) {
                  isEquivalentIndexFallback = true;
                  break;
                }
              }
            }
            cur = cur.parent;
          }
        }
        if (!isEquivalentIndexFallback) {
          pushMutant(
            "nullish-drop-fallback",
            `Drop nullish fallback \`${node.right.getText(sf).slice(0, 30)}\``,
            node.getStart(sf),
            node.getEnd(),
            node.left.getText(sf)
          );
        }
      }
    }

    // 3. Boolean literal flips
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

    // 4. Unary negation removal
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

/**
 * Masks string literals and comments with spaces (preserving exact character offsets!)
 * so structural mutators for Python, Go, and Rust never mutate inside comments or strings.
 */
function maskNonCodeRegions(content: string, lang: "python" | "go" | "rust"): string {
  const chars = content.split("");
  const n = chars.length;
  let i = 0;

  while (i < n) {
    const ch = chars[i]!;
    const next = chars[i + 1] ?? "";

    // Line comments
    if ((lang === "python" && ch === "#") || (lang !== "python" && ch === "/" && next === "/")) {
      while (i < n && chars[i] !== "\n") {
        chars[i] = " ";
        i += 1;
      }
      continue;
    }

    // Block comments (Go / Rust)
    if (lang !== "python" && ch === "/" && next === "*") {
      chars[i] = " ";
      chars[i + 1] = " ";
      i += 2;
      while (i < n) {
        if (chars[i] === "*" && chars[i + 1] === "/") {
          chars[i] = " ";
          chars[i + 1] = " ";
          i += 2;
          break;
        }
        if (chars[i] !== "\n") chars[i] = " ";
        i += 1;
      }
      continue;
    }

    // Python triple-quoted strings / docstrings
    if (lang === "python" && (ch === '"' || ch === "'") && next === ch && chars[i + 2] === ch) {
      const q = ch;
      chars[i] = " ";
      chars[i + 1] = " ";
      chars[i + 2] = " ";
      i += 3;
      while (i < n) {
        if (chars[i] === "\\" && i + 1 < n) {
          if (chars[i] !== "\n") chars[i] = " ";
          if (chars[i + 1] !== "\n") chars[i + 1] = " ";
          i += 2;
          continue;
        }
        if (chars[i] === q && chars[i + 1] === q && chars[i + 2] === q) {
          chars[i] = " ";
          chars[i + 1] = " ";
          chars[i + 2] = " ";
          i += 3;
          break;
        }
        if (chars[i] !== "\n") chars[i] = " ";
        i += 1;
      }
      continue;
    }

    // Go raw backtick strings
    if (lang === "go" && ch === "`") {
      chars[i] = " ";
      i += 1;
      while (i < n) {
        const done = chars[i] === "`";
        if (chars[i] !== "\n") chars[i] = " ";
        i += 1;
        if (done) break;
      }
      continue;
    }

    // Standard single/double quoted strings (skip Rust lifetimes like 'a)
    const isStringStart =
      ch === '"' ||
      (lang === "python" && ch === "'") ||
      (lang === "go" && ch === "'");
    if (isStringStart) {
      const q = ch;
      chars[i] = " ";
      i += 1;
      while (i < n && chars[i] !== "\n") {
        if (chars[i] === "\\" && i + 1 < n) {
          chars[i] = " ";
          if (chars[i + 1] !== "\n") chars[i + 1] = " ";
          i += 2;
          continue;
        }
        const done = chars[i] === q;
        chars[i] = " ";
        i += 1;
        if (done) break;
      }
      continue;
    }

    i += 1;
  }

  return chars.join("");
}

/**
 * Generates surgical single-point mutants for Python, Go, and Rust source files.
 * Preserves exact byte/char offsets and skips comments, strings, imports, and inline Rust #[cfg(test)] blocks.
 */
function generateStructuralMutants(
  norm: string,
  content: string,
  lang: "python" | "go" | "rust",
  targetLines?: Set<number>,
  maxForFile = 12
): Mutant[] {
  const masked = maskNonCodeRegions(content, lang);
  const rawLines = content.split("\n");
  const maskedLines = masked.split("\n");
  const mutants: Mutant[] = [];
  let seq = 0;
  let offset = 0;
  let inRustTestModule = false;

  const pushMutant = (
    lineNum: number,
    operator: string,
    description: string,
    startOffset: number,
    endOffset: number,
    mutated: string
  ) => {
    if (mutants.length >= maxForFile) return;
    if (targetLines && targetLines.size > 0 && !targetLines.has(lineNum)) return;
    const original = content.slice(startOffset, endOffset);
    if (original === mutated) return;
    seq += 1;
    mutants.push({
      id: `MUT-${path.basename(norm)}-${seq}`,
      file: norm,
      line: lineNum,
      operator,
      description,
      original,
      mutated,
      startOffset,
      endOffset,
    });
  };

  for (let i = 0; i < maskedLines.length; i++) {
    const lineNum = i + 1;
    const rawLine = rawLines[i] ?? "";
    const line = maskedLines[i]!;
    const lineStart = offset;
    offset += line.length + 1; // +1 for \n

    if (mutants.length >= maxForFile) break;

    const trimmed = line.trim();
    if (!trimmed) continue;

    // Skip Rust inline #[cfg(test)] modules and attributes/imports/definitions
    if (lang === "rust") {
      if (rawLine.includes("#[cfg(test)]")) {
        inRustTestModule = true;
        continue;
      }
      if (inRustTestModule) continue;
      if (/^(?:use |pub use |mod |pub mod |#\[|fn |pub fn |struct |pub struct |enum |pub enum |trait |impl )/.test(trimmed)) {
        continue;
      }
    }
    if (lang === "python" && /^(?:import |from |def |async def |class |@)/.test(trimmed)) {
      continue;
    }
    if (lang === "go" && /^(?:package |import |func |type )/.test(trimmed)) {
      continue;
    }

    // 1. Guard bypass: `if <cond>:` (Python) or `if <cond> {` (Go/Rust)
    if (lang === "python") {
      const pyIf = line.match(/^(\s*(?:el)?if\s+)(.+?)(\s*:\s*)$/);
      if (pyIf) {
        const cond = pyIf[2]!.trim();
        if (cond !== "False" && cond !== "True" && !rawLine.includes("__name__")) {
          const condRelStart = line.indexOf(pyIf[2]!, pyIf[1]!.length);
          pushMutant(
            lineNum,
            "guard-bypass",
            `Bypass conditional branch \`if ${rawLine.slice(condRelStart, condRelStart + pyIf[2]!.length).trim().slice(0, 40)}\` with \`False\``,
            lineStart + condRelStart,
            lineStart + condRelStart + pyIf[2]!.length,
            "False"
          );
        }
      }
    } else if (lang === "go") {
      // Skip `if x := ...; cond {` init statements so Go doesn't fail compilation with unused variable
      const goIf = line.match(/^(\s*(?:\}\s*else\s+)?if\s+)([^;{]+?)(\s*\{\s*)$/);
      if (goIf) {
        const cond = goIf[2]!.trim();
        if (cond !== "false" && cond !== "true") {
          const condRelStart = line.indexOf(goIf[2]!, goIf[1]!.length);
          pushMutant(
            lineNum,
            "guard-bypass",
            `Bypass Go conditional \`if ${rawLine.slice(condRelStart, condRelStart + goIf[2]!.length).trim().slice(0, 40)}\` with \`false\``,
            lineStart + condRelStart,
            lineStart + condRelStart + goIf[2]!.length,
            "false"
          );
        }
      }
    } else if (lang === "rust") {
      // Skip `if let ...` pattern matching
      const rsIf = line.match(/^(\s*(?:\}\s*else\s+)?if\s+)(?!let\b)([^{]+?)(\s*\{\s*)$/);
      if (rsIf) {
        const cond = rsIf[2]!.trim();
        if (cond !== "false" && cond !== "true") {
          const condRelStart = line.indexOf(rsIf[2]!, rsIf[1]!.length);
          pushMutant(
            lineNum,
            "guard-bypass",
            `Bypass Rust conditional \`if ${rawLine.slice(condRelStart, condRelStart + rsIf[2]!.length).trim().slice(0, 40)}\` with \`false\``,
            lineStart + condRelStart,
            lineStart + condRelStart + rsIf[2]!.length,
            "false"
          );
        }
      }
    }

    // 2. Boundary & equality operator mutations (avoid ->, =>, ::, <<, >>, <=>, generics)
    const opPatterns: Array<{ re: RegExp; op: string; replacement: string; label: string }> = [
      { re: /(?<![<>=!])<=(?!=)/g, op: "boundary-lte-lt", replacement: "<", label: "<= -> <" },
      { re: /(?<![<>=!])>=(?!=)/g, op: "boundary-gte-gt", replacement: ">", label: ">= -> >" },
      { re: /(?<![-<>=!])<(?![<=])/g, op: "boundary-lt-lte", replacement: "<=", label: "< -> <=" },
      { re: /(?<![-=<>=!])>(?![>=])/g, op: "boundary-gt-gte", replacement: ">=", label: "> -> >=" },
      { re: /(?<![=!<>])==(?!=)/g, op: "equality-flip", replacement: "!=", label: "== -> !=" },
      { re: /!=(?!=)/g, op: "equality-flip", replacement: "==", label: "!= -> ==" },
    ];

    if (lang === "python") {
      opPatterns.push(
        { re: /\band\b/g, op: "logical-and-or", replacement: "or", label: "and -> or" },
        { re: /\bor\b/g, op: "logical-or-and", replacement: "and", label: "or -> and" },
        { re: /\bis\s+not\s+None\b/g, op: "identity-flip", replacement: "is None", label: "is not None -> is None" },
        { re: /\bTrue\b/g, op: "boolean-flip", replacement: "False", label: "True -> False" },
        { re: /\bFalse\b/g, op: "boolean-flip", replacement: "True", label: "False -> True" }
      );
    } else {
      opPatterns.push(
        { re: /&&/g, op: "logical-and-or", replacement: "||", label: "&& -> ||" },
        { re: /\|\|/g, op: "logical-or-and", replacement: "&&", label: "|| -> &&" },
        { re: /\btrue\b/g, op: "boolean-flip", replacement: "false", label: "true -> false" },
        { re: /\bfalse\b/g, op: "boolean-flip", replacement: "true", label: "false -> true" }
      );
    }

    for (const pat of opPatterns) {
      let match: RegExpExecArray | null;
      while ((match = pat.re.exec(line)) !== null) {
        // In Rust, skip `<` / `>` that look like turbofish or generic types `Vec<T>`
        if (
          lang === "rust" &&
          (pat.op === "boundary-lt-lte" || pat.op === "boundary-gt-gte") &&
          /[A-Za-z0-9_:]<[A-Za-z0-9_&', ]+>/.test(line.slice(Math.max(0, match.index - 12), match.index + 24))
        ) {
          continue;
        }
        pushMutant(
          lineNum,
          pat.op,
          `Mutate operator (${pat.label}) in \`${rawLine.trim().slice(0, 55)}\``,
          lineStart + match.index,
          lineStart + match.index + match[0].length,
          pat.replacement
        );
      }
    }
  }

  return mutants;
}

/**
 * Generates surgical single-point mutants for TypeScript, JavaScript, Python, Go, and Rust files.
 */
export function generateMutantsForFile(
  relPath: string,
  content: string,
  targetLines?: Set<number>,
  maxForFile = 12
): Mutant[] {
  const norm = normalizePath(relPath);
  if (isTestFilePath(norm) || !MUTABLE_EXT_RE.test(norm)) return [];

  if (/\.[cm]?[jt]sx?$/.test(norm)) {
    return generateTsMutants(norm, content, targetLines, maxForFile);
  }
  if (norm.endsWith(".py")) {
    return generateStructuralMutants(norm, content, "python", targetLines, maxForFile);
  }
  if (norm.endsWith(".go")) {
    return generateStructuralMutants(norm, content, "go", targetLines, maxForFile);
  }
  if (norm.endsWith(".rs")) {
    return generateStructuralMutants(norm, content, "rust", targetLines, maxForFile);
  }
  return [];
}

const SANDBOX_SKIP = new Set([".git", ".assay-cache", "coverage", "__pycache__"]);
const SANDBOX_SYMLINK = new Set(["node_modules", ".venv", "venv"]);

function prepareSandbox(repoRoot: string): string {
  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-redteam-"));

  function copyTree(srcDir: string, dstDir: string): void {
    fs.mkdirSync(dstDir, { recursive: true });
    const entries = fs.readdirSync(srcDir, { withFileTypes: true });
    for (const entry of entries) {
      if (SANDBOX_SKIP.has(entry.name)) continue;
      const srcPath = path.join(srcDir, entry.name);
      const dstPath = path.join(dstDir, entry.name);

      if (SANDBOX_SYMLINK.has(entry.name)) {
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

function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

/**
 * Computes reverse-dependency test files ordered by proximity (direct unit tests first,
 * transitive integration tests second) so fail-fast runners kill mutants in milliseconds.
 */
interface TieredTests {
  direct: string[];
  transitive: string[];
}

function buildReverseTestLookup(
  repoAnalyses?: Map<string, FileAnalysis>
): Map<string, TieredTests> {
  const reverseDeps = new Map<string, Set<string>>();
  if (!repoAnalyses) return new Map();

  for (const [file, analysis] of repoAnalyses.entries()) {
    for (const imp of analysis.imports) {
      if (!imp.resolvedPath) continue;
      let set = reverseDeps.get(imp.resolvedPath);
      if (!set) {
        set = new Set<string>();
        reverseDeps.set(imp.resolvedPath, set);
      }
      set.add(file);
    }
  }

  const cache = new Map<string, TieredTests>();

  for (const startFile of repoAnalyses.keys()) {
    if (isTestFilePath(startFile)) continue;
    const visited = new Map<string, number>([[startFile, 0]]);
    const queue: Array<{ file: string; depth: number }> = [{ file: startFile, depth: 0 }];
    const foundTests: Array<{ file: string; depth: number }> = [];

    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur.depth >= 5) continue;
      const deps = reverseDeps.get(cur.file);
      if (!deps) continue;
      for (const dep of deps) {
        if (visited.has(dep)) continue;
        const nextDepth = cur.depth + 1;
        visited.set(dep, nextDepth);
        if (isTestFilePath(dep)) {
          foundTests.push({ file: dep, depth: nextDepth });
        } else {
          queue.push({ file: dep, depth: nextDepth });
        }
      }
    }

    foundTests.sort((a, b) => a.depth - b.depth || a.file.localeCompare(b.file));
    const direct = foundTests.filter((t) => t.depth === 1).map((t) => t.file);
    const transitive = foundTests.filter((t) => t.depth > 1).map((t) => t.file);
    cache.set(startFile, { direct, transitive });
  }

  return cache;
}

function readNpmTestScript(repoRoot: string): string | null {
  try {
    const pkgPath = path.join(repoRoot, "package.json");
    if (!fs.existsSync(pkgPath)) return null;
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { scripts?: Record<string, string> };
    return typeof pkg.scripts?.test === "string" ? pkg.scripts.test.trim() : null;
  } catch {
    return null;
  }
}

/**
 * Builds an optimized fail-fast test command scoped to impacted test files when possible,
 * safely falling back to the full test command when no static test dependents exist.
 */
function buildFastMutantCommand(
  repoRoot: string,
  baseTestCommand: string,
  impactedTests: string[]
): string {
  const trimmed = baseTestCommand.trim();
  const quotedTests = impactedTests.map(shellQuote).join(" ");

  // Unwrap `npm test` / `npm run test` to eliminate ~350ms npm CLI overhead per mutant
  let underlying = trimmed;
  if (trimmed === "npm test" || trimmed === "npm run test" || trimmed === "npm t") {
    const script = readNpmTestScript(repoRoot);
    if (script && !script.includes("&&") && !script.includes(";")) {
      underlying = script;
    }
  }

  // 1. Vitest
  if (/^(?:npx\s+)?vitest(?:\s+run)?$/.test(underlying)) {
    const localBin = path.join(repoRoot, "node_modules", ".bin", "vitest");
    const runner = fs.existsSync(localBin) ? "./node_modules/.bin/vitest" : "npx vitest";
    return impactedTests.length > 0
      ? `${runner} run --bail=1 ${quotedTests}`
      : `${runner} run --bail=1`;
  }

  // 2. Jest
  if (/^(?:npx\s+)?jest$/.test(underlying)) {
    const localBin = path.join(repoRoot, "node_modules", ".bin", "jest");
    const runner = fs.existsSync(localBin) ? "./node_modules/.bin/jest" : "npx jest";
    return impactedTests.length > 0
      ? `${runner} --bail ${quotedTests}`
      : `${runner} --bail`;
  }

  // 3. Node built-in test runner (`node --test ...`)
  if (/^node\s+--test\b/.test(underlying)) {
    if (impactedTests.length > 0) {
      return `node --test ${quotedTests}`;
    }
    return underlying;
  }

  // 4. Pytest
  if (/^(?:python3?\s+-m\s+)?pytest$/.test(underlying)) {
    return impactedTests.length > 0
      ? `${underlying} -x ${quotedTests}`
      : `${underlying} -x`;
  }

  return trimmed;
}

function executeTestCommandAsync(
  command: string,
  cwd: string,
  timeoutMs: number,
  extraEnv?: Record<string, string>
): Promise<{ exitCode: number | null; timedOut: boolean; durationMs: number; output: string }> {
  return new Promise((resolve) => {
    const start = Date.now();
    const isPosix = process.platform !== "win32";
    const child = spawn(command, {
      cwd,
      shell: true,
      detached: isPosix,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        CI: "true",
        ASSAY_MUTATION_RUN: "1",
        ...extraEnv,
      },
    });

    let output = "";
    const MAX_CAPTURE = 8192;
    const onData = (chunk: Buffer | string) => {
      if (output.length < MAX_CAPTURE) {
        output += chunk.toString();
      }
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);

    let timedOut = false;
    let settled = false;

    const killTree = () => {
      if (child.pid === undefined) return;
      try {
        if (isPosix) {
          process.kill(-child.pid, "SIGKILL");
        } else {
          child.kill("SIGKILL");
        }
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          // already exited
        }
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killTree();
    }, timeoutMs);

    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        exitCode: code,
        timedOut,
        durationMs: Date.now() - start,
        output: output.trim(),
      });
    };

    child.on("error", (err) => {
      output += `\n${err.message}`;
      finish(null);
    });

    child.on("close", (code) => {
      finish(code);
    });
  });
}

export async function runMutationTesting(opts: {
  repoRoot: string;
  diffFiles: DiffFile[];
  targetFiles: string[];
  repoAnalyses?: Map<string, FileAnalysis>;
  testCommand?: string;
  maxMutants?: number;
  timeoutMs?: number;
  concurrency?: number;
  scopeToDiffLines: boolean;
}): Promise<MutationReport> {
  const suiteStart = Date.now();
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

  const allMutants: Mutant[] = [];
  const originalContents = new Map<string, string>();

  for (const rawRel of opts.targetFiles) {
    if (allMutants.length >= maxMutants) break;
    const rel = normalizePath(rawRel);
    if (isTestFilePath(rel) || !MUTABLE_EXT_RE.test(rel)) continue;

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
      durationMs: Date.now() - suiteStart,
      skippedReason: "No mutable TypeScript, JavaScript, Python, Go, or Rust expressions found in target scope.",
    };
  }

  // Map each mutated file to its tier-1 (direct) and tier-2 (transitive) blast-radius test files
  const reverseTestLookup = buildReverseTestLookup(opts.repoAnalyses);
  const tier1Set = new Set<string>();
  const allTargetedSet = new Set<string>();
  let anyFallbackFullSuite = false;

  for (const file of originalContents.keys()) {
    const tiers = reverseTestLookup.get(file);
    const totalForFile = (tiers?.direct.length ?? 0) + (tiers?.transitive.length ?? 0);
    if (!tiers || totalForFile === 0) {
      anyFallbackFullSuite = true;
    } else {
      const primary = tiers.direct.length > 0 ? tiers.direct : tiers.transitive;
      for (const tf of primary) tier1Set.add(tf);
      for (const tf of tiers.direct) allTargetedSet.add(tf);
      for (const tf of tiers.transitive) allTargetedSet.add(tf);
    }
  }
  const tier1Files = Array.from(tier1Set).sort();
  const targetedTestFiles = Array.from(allTargetedSet).sort();

  const defaultWorkers = Math.max(1, Math.min(os.cpus().length, 4));
  const workerCount = Math.max(
    1,
    Math.min(opts.concurrency ?? defaultWorkers, allMutants.length)
  );
  const hasCargo = fs.existsSync(path.join(opts.repoRoot, "Cargo.toml"));

  const sandboxes: string[] = [];
  for (let w = 0; w < workerCount; w++) {
    sandboxes.push(prepareSandbox(opts.repoRoot));
  }

  const orderedResults: Array<MutantResult | undefined> = new Array(allMutants.length);

  try {
    // 1. Verify baseline passes in sandbox[0] (using primary tier-1 targeted tests when covered, else full suite)
    const baselineCmd =
      !anyFallbackFullSuite && tier1Files.length > 0
        ? buildFastMutantCommand(opts.repoRoot, testCommand, tier1Files)
        : buildFastMutantCommand(opts.repoRoot, testCommand, []);
    const baselineEnv: Record<string, string> = hasCargo
      ? { CARGO_TARGET_DIR: path.join(sandboxes[0]!, ".assay-cargo-target") }
      : {};

    const baseline = await executeTestCommandAsync(
      baselineCmd,
      sandboxes[0]!,
      timeoutMs * 2,
      baselineEnv
    );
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
        targetedTestFiles,
        durationMs: Date.now() - suiteStart,
        skippedReason: `Baseline test suite failed before mutation testing (exit ${baseline.exitCode ?? "timeout"}): ${baseline.output.slice(0, 300)}`,
      };
    }

    // 2. Execute mutants concurrently across isolated worker sandboxes (Tier-1 unit -> Tier-2 integration escalation)
    let nextIdx = 0;
    const runWorker = async (workerId: number): Promise<void> => {
      const sandboxDir = sandboxes[workerId]!;
      const workerEnv: Record<string, string> = hasCargo
        ? { CARGO_TARGET_DIR: path.join(sandboxDir, ".assay-cargo-target") }
        : {};

      while (true) {
        const idx = nextIdx;
        nextIdx += 1;
        if (idx >= allMutants.length) break;

        const mutant = allMutants[idx]!;
        const orig = originalContents.get(mutant.file);
        if (orig === undefined) continue;

        const tiers = reverseTestLookup.get(mutant.file);
        const tier1 = tiers && tiers.direct.length > 0 ? tiers.direct : (tiers?.transitive ?? []);
        const tier2 = tiers && tiers.direct.length > 0 ? tiers.transitive : [];
        const cmdTier1 = buildFastMutantCommand(opts.repoRoot, testCommand, tier1);

        const sandboxFile = path.join(sandboxDir, mutant.file);
        const mutatedContent =
          orig.slice(0, mutant.startOffset) + mutant.mutated + orig.slice(mutant.endOffset);

        fs.writeFileSync(sandboxFile, mutatedContent, "utf8");
        try {
          let run = await executeTestCommandAsync(cmdTier1, sandboxDir, timeoutMs, workerEnv);
          // Only escalate to tier-2 transitive integration suites if tier-1 unit tests let the mutant survive!
          if (!run.timedOut && run.exitCode === 0 && tier2.length > 0) {
            const cmdTier2 = buildFastMutantCommand(opts.repoRoot, testCommand, tier2);
            const run2 = await executeTestCommandAsync(cmdTier2, sandboxDir, timeoutMs, workerEnv);
            run = {
              exitCode: run2.exitCode,
              timedOut: run2.timedOut,
              durationMs: run.durationMs + run2.durationMs,
              output: run2.output,
            };
          }

          let status: MutantResult["status"];
          if (run.timedOut) {
            status = "timeout";
          } else if (run.exitCode === 0) {
            status = "survived";
          } else {
            status = "killed";
          }
          orderedResults[idx] = {
            mutant,
            status,
            durationMs: run.durationMs,
            outputSnippet: status === "survived" ? undefined : run.output.slice(0, 240),
          };
        } finally {
          fs.writeFileSync(sandboxFile, orig, "utf8");
        }
      }
    };

    await Promise.all(sandboxes.map((_, wIdx) => runWorker(wIdx)));
  } finally {
    for (const dir of sandboxes) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  const results = orderedResults.filter((r): r is MutantResult => r !== undefined);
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
    targetedTestFiles,
    durationMs: Date.now() - suiteStart,
  };
}
