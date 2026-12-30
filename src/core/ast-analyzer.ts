import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type {
  FileAnalysis,
  ImportInfo,
  InterfaceMemberInfo,
  ParamInfo,
  SideEffectCategory,
  SymbolInfo,
} from "../types.js";
import { normalizePath } from "../utils/glob.js";

export function detectLanguage(filePath: string): FileAnalysis["language"] {
  const ext = path.extname(filePath).toLowerCase();
  if ([".ts", ".tsx", ".mts", ".cts"].includes(ext)) return "typescript";
  if ([".js", ".jsx", ".mjs", ".cjs"].includes(ext)) return "javascript";
  if (ext === ".py") return "python";
  if (ext === ".go") return "go";
  if (ext === ".rs") return "rust";
  if (ext === ".sql") return "sql";
  return "other";
}

export function isTestFilePath(filePath: string): boolean {
  const p = normalizePath(filePath);
  return (
    /(?:^|\/)(?:__tests__|tests?|spec|specs)\//.test(p) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(p) ||
    /_test\.(?:go|py|rs)$/.test(p) ||
    /(?:^|\/)test_[^/]+\.py$/.test(p)
  );
}

export function isLikelyEntrypoint(filePath: string, content: string): boolean {
  const p = normalizePath(filePath);
  if (isTestFilePath(p)) return false;
  if (
    /(?:^|\/)(?:index|main|app|server|cli|handler|route|routes|page|layout|api)\.[cm]?[jt]sx?$/.test(p) ||
    /(?:^|\/)(?:routes|controllers|handlers|endpoints|pages|api|cmd)\//.test(p) ||
    /(?:^|\/)(?:main|app|wsgi|asgi|manage)\.py$/.test(p) ||
    /(?:^|\/)main\.go$/.test(p) ||
    /(?:^|\/)(?:main|lib)\.rs$/.test(p)
  ) {
    return true;
  }
  return /\b(?:app|router|server)\.(?:get|post|put|patch|delete|use|listen)\s*\(/.test(content);
}

const SIDE_EFFECT_PATTERNS: Array<{ category: SideEffectCategory; regex: RegExp; pathHint?: RegExp }> = [
  {
    category: "database",
    regex:
      /\b(?:prisma|knex|sequelize|drizzle|mongoose|typeorm|pg|mysql|sqlite|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|\.query\s*\(|\.execute\s*\()/i,
    pathHint: /(?:db|database|repo|repository|repositories|model|models|store|prisma)/i,
  },
  {
    category: "network",
    regex:
      /(?:\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bsuperagent\b|\bhttp\.request\b|\bhttps\.request\b|\bWebSocket\b|\bgrpc\b|\brequests\.(?:get|post|put|delete)\b|\bhttp\.(?:Get|Post|Do)\b)/,
  },
  {
    category: "auth",
    regex:
      /\b(?:jwt|jsonwebtoken|passport|oauth|bcrypt|argon2|authorize|authenticate|requireAuth|checkPermission|rbac|session|cookie|bearer|setHeader\s*\(\s*['"]Authorization)/i,
    pathHint: /(?:auth|login|session|permission|rbac|acl|guard)/i,
  },
  {
    category: "filesystem",
    regex:
      /\b(?:fs\.(?:read|write|append|unlink|rm|mkdir|rename|copy|createWriteStream)|fsPromises\.|writeFileSync|readFileSync|os\.Open|os\.WriteFile|open\s*\([^)]*['"][wa])/i,
  },
  {
    category: "env-config",
    regex: /\b(?:process\.env|import\.meta\.env|os\.environ|os\.Getenv|dotenv)\b/,
  },
  {
    category: "crypto-security",
    regex:
      /\b(?:crypto\.|createHash|createCipher|createHmac|subtle\.|timingSafeEqual|rejectUnauthorized|CORS|helmet|csrf)/i,
  },
  {
    category: "queue-events",
    regex: /\b(?:kafka|bullmq|amqp|rabbitmq|sqs|pubsub|eventBus|emit\s*\(|publish\s*\(|enqueue\s*\()/i,
  },
  {
    category: "schema-migration",
    regex: /\b(?:ALTER\s+TABLE|CREATE\s+TABLE|DROP\s+TABLE|ADD\s+COLUMN|DROP\s+COLUMN|migration)/i,
    pathHint: /(?:migration|migrations|schema\.prisma|\.sql$)/i,
  },
  {
    category: "money-billing",
    regex:
      /\b(?:stripe|paypal|invoice|charge|refund|payout|billing|ledger|balance|transferAmount|currency|amountCents|cents)\b/i,
    pathHint: /(?:billing|payment|payments|ledger|transfer|wallet|invoice|checkout)/i,
  },
  {
    category: "process-exec",
    regex: /(?:\bchild_process\b|\bexecSync\b|\bexecFile\b|\bspawnSync\b|\bspawn\s*\(|\bsubprocess\.|\bos\.system\b|\bexec\.Command\b)/,
  },
];

export function detectSideEffects(filePath: string, content: string): SideEffectCategory[] {
  const norm = normalizePath(filePath);
  if (/(?:\.md|\.txt|\.rst|LICENSE|CHANGELOG|README)$/i.test(norm)) {
    return [];
  }
  const found = new Set<SideEffectCategory>();
  for (const entry of SIDE_EFFECT_PATTERNS) {
    if (entry.regex.test(content) || (entry.pathHint && entry.pathHint.test(norm))) {
      found.add(entry.category);
    }
  }
  return Array.from(found);
}

export interface PathAliasRule {
  prefix: string;
  hasWildcard: boolean;
  targets: string[]; // normalized repo-relative target templates (with * if hasWildcard)
}

export interface PathAliasConfig {
  baseUrl: string | null; // normalized repo-relative directory ("" for repoRoot)
  rules: PathAliasRule[];
  workspacePackages: Map<string, string>; // packageName -> repo-relative entry prefix
}

function resolveCandidatePath(rawCandidate: string, allFilesSet: Set<string>): string | null {
  const raw = normalizePath(path.posix.normalize(rawCandidate));
  const baseNoExt = raw.replace(/\.(?:[cm]?js|jsx)$/, "");
  const candidates = [
    raw,
    `${raw}.ts`,
    `${raw}.tsx`,
    `${raw}.mts`,
    `${raw}.cts`,
    `${raw}.js`,
    `${raw}.jsx`,
    `${raw}.mjs`,
    `${raw}.cjs`,
    `${raw}.py`,
    `${baseNoExt}.ts`,
    `${baseNoExt}.tsx`,
    `${baseNoExt}.mts`,
    `${baseNoExt}.cts`,
    `${baseNoExt}.js`,
    `${baseNoExt}.jsx`,
    `${raw}/index.ts`,
    `${raw}/index.tsx`,
    `${raw}/index.mts`,
    `${raw}/index.js`,
    `${raw}/index.mjs`,
    `${baseNoExt}/index.ts`,
    `${baseNoExt}/index.tsx`,
    `${baseNoExt}/index.js`,
    `${raw}/__init__.py`,
  ];

  for (const candidate of candidates) {
    const clean = normalizePath(candidate);
    if (allFilesSet.has(clean)) {
      return clean;
    }
  }
  return null;
}

/**
 * Loads tsconfig.json / jsconfig.json compilerOptions.baseUrl & paths (including relative `extends`)
 * plus workspace package.json names for monorepo cross-package resolution.
 */
export function loadPathAliases(repoRoot: string, allFilesSet: Set<string>): PathAliasConfig {
  const rules: PathAliasRule[] = [];
  let resolvedBaseUrl: string | null = null;
  const workspacePackages = new Map<string, string>();

  // 1. Discover workspace sub-packages (e.g. packages/db/package.json -> "@acme/db")
  for (const rel of allFilesSet) {
    if (rel !== "package.json" && rel.endsWith("/package.json")) {
      try {
        const pkgDir = path.posix.dirname(rel);
        const raw = JSON.parse(fs.readFileSync(path.join(repoRoot, rel), "utf8")) as {
          name?: string;
          main?: string;
          module?: string;
          source?: string;
        };
        if (raw.name && typeof raw.name === "string") {
          const entryHint = raw.source ?? raw.module ?? raw.main;
          const targetBase = entryHint
            ? normalizePath(path.posix.join(pkgDir, entryHint))
            : fs.existsSync(path.join(repoRoot, pkgDir, "src"))
              ? `${pkgDir}/src`
              : pkgDir;
          workspacePackages.set(raw.name, targetBase);
        }
      } catch {
        // ignore invalid sub-package.json
      }
    }
  }

  // 2. Parse tsconfig.json / jsconfig.json
  function readCompilerOptions(configAbsPath: string, depth = 0): {
    baseUrl?: string;
    paths?: Record<string, string[]>;
    configDir: string;
  } | null {
    if (depth > 4 || !fs.existsSync(configAbsPath)) return null;
    const parsed = ts.readConfigFile(configAbsPath, ts.sys.readFile);
    if (parsed.error || !parsed.config || typeof parsed.config !== "object") return null;
    const cfg = parsed.config as {
      extends?: string;
      compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> };
    };
    const configDir = path.dirname(configAbsPath);
    let parentOpts: { baseUrl?: string; paths?: Record<string, string[]>; configDir: string } | null = null;
    if (typeof cfg.extends === "string" && cfg.extends.startsWith(".")) {
      const extCandidate = cfg.extends.endsWith(".json") ? cfg.extends : `${cfg.extends}.json`;
      parentOpts = readCompilerOptions(path.resolve(configDir, extCandidate), depth + 1);
    }
    return {
      baseUrl: cfg.compilerOptions?.baseUrl ?? parentOpts?.baseUrl,
      paths: { ...(parentOpts?.paths ?? {}), ...(cfg.compilerOptions?.paths ?? {}) },
      configDir: cfg.compilerOptions?.baseUrl ? configDir : (parentOpts?.configDir ?? configDir),
    };
  }

  for (const cfgName of ["tsconfig.json", "tsconfig.base.json", "jsconfig.json"]) {
    const abs = path.join(repoRoot, cfgName);
    const opts = readCompilerOptions(abs);
    if (!opts) continue;

    const baseDirAbs = opts.baseUrl ? path.resolve(opts.configDir, opts.baseUrl) : opts.configDir;
    const baseDirRel = normalizePath(path.relative(repoRoot, baseDirAbs));
    if (opts.baseUrl !== undefined) {
      resolvedBaseUrl = baseDirRel === "." ? "" : baseDirRel;
    }

    if (opts.paths) {
      for (const [pattern, targets] of Object.entries(opts.paths)) {
        if (!Array.isArray(targets) || targets.length === 0) continue;
        const starIdx = pattern.indexOf("*");
        const hasWildcard = starIdx !== -1;
        const prefix = hasWildcard ? pattern.slice(0, starIdx) : pattern;
        const mappedTargets = targets
          .filter((t): t is string => typeof t === "string")
          .map((t) => {
            const joined = baseDirRel && baseDirRel !== "." ? path.posix.join(baseDirRel, t) : t;
            return normalizePath(joined);
          });
        if (mappedTargets.length > 0) {
          rules.push({ prefix, hasWildcard, targets: mappedTargets });
        }
      }
    }
    break;
  }

  return { baseUrl: resolvedBaseUrl, rules, workspacePackages };
}

/**
 * Resolves relative, tsconfig path-aliased (@/*, ~/*, baseUrl), and workspace package imports
 * to project-relative file paths.
 */
export function resolveImportSpecifier(
  fromFile: string,
  specifier: string,
  allFilesSet: Set<string>,
  aliases?: PathAliasConfig
): string | null {
  if (!specifier) return null;

  // 1. Standard relative imports (./foo, ../bar.js)
  if (specifier.startsWith(".")) {
    const fromDir = path.posix.dirname(normalizePath(fromFile));
    const raw = path.posix.normalize(path.posix.join(fromDir, specifier));
    return resolveCandidatePath(raw, allFilesSet);
  }

  // 2. Configured tsconfig/jsconfig `paths` rules
  if (aliases) {
    for (const rule of aliases.rules) {
      if (rule.hasWildcard && specifier.startsWith(rule.prefix)) {
        const rest = specifier.slice(rule.prefix.length);
        for (const targetTpl of rule.targets) {
          const filled = targetTpl.replace("*", rest);
          const hit = resolveCandidatePath(filled, allFilesSet);
          if (hit) return hit;
        }
      } else if (!rule.hasWildcard && specifier === rule.prefix) {
        for (const targetTpl of rule.targets) {
          const hit = resolveCandidatePath(targetTpl, allFilesSet);
          if (hit) return hit;
        }
      }
    }

    // 3. Workspace package resolution (@acme/pkg or @acme/pkg/subpath)
    for (const [pkgName, pkgEntryBase] of aliases.workspacePackages.entries()) {
      if (specifier === pkgName) {
        const hit =
          resolveCandidatePath(pkgEntryBase, allFilesSet) ??
          resolveCandidatePath(`${pkgEntryBase}/src`, allFilesSet);
        if (hit) return hit;
      } else if (specifier.startsWith(`${pkgName}/`)) {
        const sub = specifier.slice(pkgName.length + 1);
        const pkgRoot = pkgEntryBase.replace(/\/src$/, "");
        const hit =
          resolveCandidatePath(path.posix.join(pkgEntryBase, sub), allFilesSet) ??
          resolveCandidatePath(path.posix.join(pkgRoot, sub), allFilesSet);
        if (hit) return hit;
      }
    }

    // 4. `baseUrl` non-relative resolution (e.g. `import "services/auth"` with baseUrl="src")
    if (aliases.baseUrl !== null) {
      const candidate = aliases.baseUrl ? path.posix.join(aliases.baseUrl, specifier) : specifier;
      const hit = resolveCandidatePath(candidate, allFilesSet);
      if (hit) return hit;
    }
  }

  // 5. Common zero-config convention fallback: `@/foo` or `~/foo` -> `src/foo` or `foo`
  if (specifier.startsWith("@/") || specifier.startsWith("~/")) {
    const sub = specifier.slice(2);
    return (
      resolveCandidatePath(`src/${sub}`, allFilesSet) ??
      resolveCandidatePath(`app/${sub}`, allFilesSet) ??
      resolveCandidatePath(sub, allFilesSet)
    );
  }

  return null;
}

/**
 * Backwards-compatible wrapper around resolveImportSpecifier.
 */
export function resolveRelativeImport(
  fromFile: string,
  specifier: string,
  allFilesSet: Set<string>,
  aliases?: PathAliasConfig
): string | null {
  return resolveImportSpecifier(fromFile, specifier, allFilesSet, aliases);
}

export function parseTsSourceFile(filePath: string, content: string): ts.SourceFile {
  const ext = path.extname(filePath).toLowerCase();
  const scriptKind =
    ext === ".tsx"
      ? ts.ScriptKind.TSX
      : ext === ".jsx"
        ? ts.ScriptKind.JSX
        : ext === ".js" || ext === ".mjs" || ext === ".cjs"
          ? ts.ScriptKind.JS
          : ts.ScriptKind.TS;
  return ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKind);
}

function getLineNumber(sf: ts.SourceFile, pos: number): number {
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function hasAsyncModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  const mods = ts.getModifiers(node);
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
}

function extractParams(sf: ts.SourceFile, params: ts.NodeArray<ts.ParameterDeclaration>): ParamInfo[] {
  return params.map((p) => ({
    name: p.name.getText(sf),
    type: p.type ? p.type.getText(sf).replace(/\s+/g, " ") : "unknown",
    optional: Boolean(p.questionToken || p.initializer),
    hasDefault: Boolean(p.initializer),
  }));
}

function formatSignature(
  name: string,
  params: ParamInfo[],
  returnType?: string,
  isAsync?: boolean
): string {
  const paramStr = params
    .map((p) => `${p.name}${p.optional ? "?" : ""}: ${p.type}`)
    .join(", ");
  const ret = returnType ? `: ${returnType}` : "";
  return `${isAsync ? "async " : ""}${name}(${paramStr})${ret}`;
}

export interface FunctionSpan {
  name: string;
  startLine: number;
  endLine: number;
  text: string;
  exported: boolean;
}

/**
 * Extracts all top-level and class method function spans from a TS/JS file.
 */
export function extractTsFunctionSpans(filePath: string, content: string): FunctionSpan[] {
  const sf = parseTsSourceFile(filePath, content);
  const spans: FunctionSpan[] = [];

  function visit(node: ts.Node): void {
    if (ts.isFunctionDeclaration(node) && node.body) {
      spans.push({
        name: node.name?.getText(sf) ?? "<anonymous>",
        startLine: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
        text: node.getText(sf),
        exported: hasExportModifier(node),
      });
    } else if (ts.isMethodDeclaration(node) && node.body) {
      spans.push({
        name: node.name.getText(sf),
        startLine: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
        text: node.getText(sf),
        exported: true,
      });
    } else if (ts.isVariableStatement(node)) {
      const exported = hasExportModifier(node);
      for (const decl of node.declarationList.declarations) {
        if (
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          spans.push({
            name: decl.name.getText(sf),
            startLine: getLineNumber(sf, node.getStart(sf)),
            endLine: getLineNumber(sf, node.getEnd()),
            text: node.getText(sf),
            exported,
          });
        }
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ["get", "post", "put", "patch", "delete", "all", "use"].includes(node.expression.name.text)
    ) {
      const routeArg = node.arguments[0];
      const routeName = routeArg ? routeArg.getText(sf) : "route";
      spans.push({
        name: `${node.expression.getText(sf)}(${routeName})`,
        startLine: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
        text: node.getText(sf),
        exported: true,
      });
      return;
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return spans;
}

function extractPythonFunctionSpans(content: string): FunctionSpan[] {
  const lines = content.split(/\r?\n/);
  const spans: FunctionSpan[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const defMatch = line.match(/^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
    if (!defMatch) continue;

    const baseIndent = defMatch[1]!.replace(/\t/g, "    ").length;
    const name = defMatch[2]!;
    const startLine = i + 1;
    let endIdx = i;

    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j]!;
      const trimmed = next.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        if (trimmed) endIdx = j;
        continue;
      }
      const nextIndent = (next.match(/^[ \t]*/)?.[0] ?? "").replace(/\t/g, "    ").length;
      // Allow multi-line signature continuations before colon
      if (nextIndent <= baseIndent && !next.trimStart().startsWith(")")) {
        break;
      }
      endIdx = j;
    }

    spans.push({
      name,
      startLine,
      endLine: endIdx + 1,
      text: lines.slice(i, endIdx + 1).join("\n"),
      exported: baseIndent === 0 && !name.startsWith("_"),
    });
  }

  return spans;
}

function countBracesOutsideStrings(line: string): number {
  let delta = 0;
  let inDouble = false;
  let inBacktick = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    const next = line[i + 1] ?? "";
    if (!inDouble && !inBacktick && ch === "/" && next === "/") break;
    if (ch === "\\" && inDouble) {
      i += 1;
      continue;
    }
    if (!inBacktick && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inDouble && ch === "`") {
      inBacktick = !inBacktick;
      continue;
    }
    if (!inDouble && !inBacktick) {
      if (ch === "{") delta += 1;
      else if (ch === "}") delta -= 1;
    }
  }
  return delta;
}

function extractBraceFunctionSpans(content: string, lang: "go" | "rust"): FunctionSpan[] {
  const lines = content.split(/\r?\n/);
  const spans: FunctionSpan[] = [];
  const headerRe =
    lang === "go"
      ? /^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(/
      : /^\s*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = line.match(headerRe);
    if (!m) continue;

    const name = lang === "go" ? m[1]! : m[2]!;
    const exported = lang === "go" ? /^[A-Z]/.test(name) : Boolean(m[1]);

    // Find opening brace and match until depth returns to 0
    let depth = 0;
    let sawOpen = false;
    let endIdx = i;
    for (let j = i; j < lines.length; j++) {
      const l = lines[j]!;
      if (!sawOpen && l.trim().endsWith(";")) {
        // Trait method declaration without body
        break;
      }
      if (l.includes("{")) sawOpen = true;
      depth += countBracesOutsideStrings(l);
      endIdx = j;
      if (sawOpen && depth <= 0) {
        spans.push({
          name,
          startLine: i + 1,
          endLine: endIdx + 1,
          text: lines.slice(i, endIdx + 1).join("\n"),
          exported,
        });
        break;
      }
    }
  }

  return spans;
}

/**
 * Extracts function spans across TypeScript, JavaScript, Python, Go, and Rust.
 */
export function extractFunctionSpans(filePath: string, content: string): FunctionSpan[] {
  const lang = detectLanguage(filePath);
  if (lang === "typescript" || lang === "javascript") {
    return extractTsFunctionSpans(filePath, content);
  }
  if (lang === "python") {
    return extractPythonFunctionSpans(content);
  }
  if (lang === "go" || lang === "rust") {
    return extractBraceFunctionSpans(content, lang);
  }
  return [];
}

function analyzeTypeScriptFile(
  filePath: string,
  content: string,
  allFilesSet: Set<string>,
  aliases?: PathAliasConfig
): { imports: ImportInfo[]; symbols: SymbolInfo[] } {
  const sf = parseTsSourceFile(filePath, content);
  const imports: ImportInfo[] = [];
  const symbols: SymbolInfo[] = [];

  function visit(node: ts.Node): void {
    // Imports
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const specifier = node.moduleSpecifier.text;
      const namedImports: string[] = [];
      let isTypeOnly = false;
      if (node.importClause) {
        isTypeOnly = Boolean(node.importClause.isTypeOnly);
        if (node.importClause.name) {
          namedImports.push(node.importClause.name.text);
        }
        if (node.importClause.namedBindings) {
          if (ts.isNamedImports(node.importClause.namedBindings)) {
            for (const el of node.importClause.namedBindings.elements) {
              namedImports.push(el.name.text);
            }
          } else if (ts.isNamespaceImport(node.importClause.namedBindings)) {
            namedImports.push(`* as ${node.importClause.namedBindings.name.text}`);
          }
        }
      }
      imports.push({
        specifier,
        resolvedPath: resolveImportSpecifier(filePath, specifier, allFilesSet, aliases),
        line: getLineNumber(sf, node.getStart(sf)),
        namedImports,
        isTypeOnly,
      });
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      const specifier = node.moduleSpecifier.text;
      const namedExports: string[] = [];
      if (node.exportClause && ts.isNamedExports(node.exportClause)) {
        for (const el of node.exportClause.elements) {
          namedExports.push(el.name.text);
          if (!node.isTypeOnly && !el.isTypeOnly) {
            symbols.push({
              name: el.name.text,
              kind: "const",
              exported: true,
              params: [],
              signature: `export { ${el.getText(sf)} } from "${specifier}"`,
              line: getLineNumber(sf, el.getStart(sf)),
              endLine: getLineNumber(sf, el.getEnd()),
            });
          }
        }
      } else {
        namedExports.push("*");
      }
      imports.push({
        specifier,
        resolvedPath: resolveImportSpecifier(filePath, specifier, allFilesSet, aliases),
        line: getLineNumber(sf, node.getStart(sf)),
        namedImports: namedExports,
        isTypeOnly: Boolean(node.isTypeOnly),
      });
    } else if (
      ts.isCallExpression(node) &&
      node.expression.getText(sf) === "require" &&
      node.arguments.length === 1 &&
      ts.isStringLiteral(node.arguments[0]!)
    ) {
      const specifier = node.arguments[0]!.text;
      imports.push({
        specifier,
        resolvedPath: resolveImportSpecifier(filePath, specifier, allFilesSet, aliases),
        line: getLineNumber(sf, node.getStart(sf)),
        namedImports: [],
        isTypeOnly: false,
      });
    }

    // Exported & top-level symbols
    if (ts.isFunctionDeclaration(node) && node.name) {
      const exported = hasExportModifier(node);
      const isAsync = hasAsyncModifier(node);
      const params = extractParams(sf, node.parameters);
      const returnType = node.type ? node.type.getText(sf).replace(/\s+/g, " ") : undefined;
      symbols.push({
        name: node.name.text,
        kind: "function",
        exported,
        params,
        returnType,
        isAsync,
        signature: formatSignature(node.name.text, params, returnType, isAsync),
        line: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
      });
    } else if (ts.isVariableStatement(node)) {
      const exported = hasExportModifier(node);
      for (const decl of node.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name)) continue;
        const name = decl.name.text;
        const init = decl.initializer;
        if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
          const isAsync = hasAsyncModifier(init);
          const params = extractParams(sf, init.parameters);
          const returnType = init.type ? init.type.getText(sf).replace(/\s+/g, " ") : undefined;
          symbols.push({
            name,
            kind: "function",
            exported,
            params,
            returnType,
            isAsync,
            signature: formatSignature(name, params, returnType, isAsync),
            line: getLineNumber(sf, node.getStart(sf)),
            endLine: getLineNumber(sf, node.getEnd()),
          });
        } else if (exported) {
          const typeText = decl.type ? decl.type.getText(sf).replace(/\s+/g, " ") : "const";
          symbols.push({
            name,
            kind: "const",
            exported: true,
            params: [],
            returnType: typeText,
            signature: `const ${name}: ${typeText}`,
            line: getLineNumber(sf, node.getStart(sf)),
            endLine: getLineNumber(sf, node.getEnd()),
          });
        }
      }
    } else if (ts.isClassDeclaration(node) && node.name) {
      const exported = hasExportModifier(node);
      const className = node.name.text;
      symbols.push({
        name: className,
        kind: "class",
        exported,
        params: [],
        signature: `class ${className}`,
        line: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
      });
      for (const member of node.members) {
        if (ts.isMethodDeclaration(member) && ts.isIdentifier(member.name)) {
          const isPrivate = ts
            .getModifiers(member)
            ?.some((m) => m.kind === ts.SyntaxKind.PrivateKeyword);
          if (isPrivate) continue;
          const isAsync = hasAsyncModifier(member);
          const params = extractParams(sf, member.parameters);
          const returnType = member.type ? member.type.getText(sf).replace(/\s+/g, " ") : undefined;
          const qualified = `${className}.${member.name.text}`;
          symbols.push({
            name: qualified,
            kind: "method",
            exported,
            params,
            returnType,
            isAsync,
            signature: formatSignature(qualified, params, returnType, isAsync),
            line: getLineNumber(sf, member.getStart(sf)),
            endLine: getLineNumber(sf, member.getEnd()),
          });
        }
      }
    } else if (ts.isInterfaceDeclaration(node)) {
      const exported = hasExportModifier(node);
      const interfaceMembers: InterfaceMemberInfo[] = [];
      for (const m of node.members) {
        if (ts.isPropertySignature(m) && m.name) {
          interfaceMembers.push({
            name: m.name.getText(sf),
            type: m.type ? m.type.getText(sf).replace(/\s+/g, " ") : "unknown",
            optional: Boolean(m.questionToken),
          });
        } else if (ts.isMethodSignature(m) && m.name) {
          const mParams = extractParams(sf, m.parameters);
          const mRet = m.type ? m.type.getText(sf).replace(/\s+/g, " ") : "unknown";
          interfaceMembers.push({
            name: m.name.getText(sf),
            type: `(${mParams.map((p) => `${p.name}${p.optional ? "?" : ""}: ${p.type}`).join(", ")}) => ${mRet}`,
            optional: Boolean(m.questionToken),
          });
        }
      }
      const members = node.members
        .map((m) => m.getText(sf).replace(/\s+/g, " ").replace(/;$/, ""))
        .sort()
        .join("; ");
      symbols.push({
        name: node.name.text,
        kind: "interface",
        exported,
        params: [],
        interfaceMembers,
        signature: `interface ${node.name.text} { ${members} }`,
        line: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
      });
    } else if (ts.isTypeAliasDeclaration(node)) {
      const exported = hasExportModifier(node);
      symbols.push({
        name: node.name.text,
        kind: "type",
        exported,
        params: [],
        signature: `type ${node.name.text} = ${node.type.getText(sf).replace(/\s+/g, " ")}`,
        line: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
      });
    } else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ["get", "post", "put", "patch", "delete"].includes(node.expression.name.text.toLowerCase()) &&
      node.arguments.length >= 2 &&
      ts.isStringLiteral(node.arguments[0]!)
    ) {
      const method = node.expression.name.text.toUpperCase();
      const routePath = node.arguments[0]!.text;
      symbols.push({
        name: `${method} ${routePath}`,
        kind: "route",
        exported: true,
        params: [],
        signature: `${method} ${routePath}`,
        line: getLineNumber(sf, node.getStart(sf)),
        endLine: getLineNumber(sf, node.getEnd()),
      });
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { imports, symbols };
}

function analyzePythonFile(
  filePath: string,
  content: string,
  allFilesSet: Set<string>
): { imports: ImportInfo[]; symbols: SymbolInfo[] } {
  const imports: ImportInfo[] = [];
  const symbols: SymbolInfo[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const fromMatch = line.match(/^\s*from\s+([.\w]+)\s+import\s+(.+)$/);
    if (fromMatch) {
      const mod = fromMatch[1]!;
      const named = fromMatch[2]!.split(",").map((s) => s.trim().split(/\s+as\s+/)[0]!).filter(Boolean);
      const relSpec = mod.startsWith(".")
        ? mod.replace(/^\.+/, (dots) => "../".repeat(Math.max(0, dots.length - 1)) || "./").replace(/\./g, "/")
        : mod.replace(/\./g, "/");
      const resolved =
        resolveRelativeImport(filePath, relSpec.startsWith(".") ? relSpec : `./${relSpec}`, allFilesSet) ??
        (allFilesSet.has(`${relSpec}.py`) ? `${relSpec}.py` : null);
      imports.push({
        specifier: mod,
        resolvedPath: resolved,
        line: lineNum,
        namedImports: named,
        isTypeOnly: false,
      });
      return;
    }

    const impMatch = line.match(/^\s*import\s+([\w.]+)/);
    if (impMatch) {
      const mod = impMatch[1]!;
      const pathGuess = `${mod.replace(/\./g, "/")}.py`;
      imports.push({
        specifier: mod,
        resolvedPath: allFilesSet.has(pathGuess) ? pathGuess : null,
        line: lineNum,
        namedImports: [],
        isTypeOnly: false,
      });
      return;
    }

    const defMatch = line.match(/^(\s*)(async\s+)?def\s+(\w+)\s*\(([^)]*)\)(?:\s*->\s*([^:]+))?:/);
    if (defMatch) {
      const indent = defMatch[1]!.length;
      const isAsync = Boolean(defMatch[2]);
      const name = defMatch[3]!;
      const rawParams = defMatch[4]!.trim();
      const returnType = defMatch[5]?.trim();
      const params: ParamInfo[] = rawParams
        ? rawParams
            .split(",")
            .map((p) => p.trim())
            .filter((p) => p && p !== "self" && p !== "cls")
            .map((p) => {
              const hasDefault = p.includes("=");
              const noDef = p.split("=")[0]!.trim();
              const [pName, pType] = noDef.split(":").map((s) => s.trim());
              return {
                name: pName ?? noDef,
                type: pType ?? "Any",
                optional: hasDefault,
                hasDefault,
              };
            })
        : [];
      symbols.push({
        name,
        kind: indent === 0 ? "function" : "method",
        exported: indent === 0 && !name.startsWith("_"),
        params,
        returnType,
        isAsync,
        signature: formatSignature(name, params, returnType, isAsync),
        line: lineNum,
        endLine: lineNum,
      });
    }
  });

  return { imports, symbols };
}

function analyzeGoFile(
  filePath: string,
  content: string,
  allFilesSet: Set<string>
): { imports: ImportInfo[]; symbols: SymbolInfo[] } {
  const imports: ImportInfo[] = [];
  const symbols: SymbolInfo[] = [];
  const lines = content.split(/\r?\n/);

  let inImportBlock = false;
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const trimmed = line.trim();
    if (trimmed.startsWith("import (")) {
      inImportBlock = true;
      return;
    }
    if (inImportBlock) {
      if (trimmed === ")") {
        inImportBlock = false;
        return;
      }
      const m = trimmed.match(/"([^"]+)"/);
      if (m) {
        const spec = m[1]!;
        const localGuess = Array.from(allFilesSet).find((f) => f.endsWith(`/${spec}.go`) || f.startsWith(`${spec}/`));
        imports.push({
          specifier: spec,
          resolvedPath: localGuess ?? null,
          line: lineNum,
          namedImports: [],
          isTypeOnly: false,
        });
      }
      return;
    }

    const singleImp = trimmed.match(/^import\s+(?:\w+\s+)?"([^"]+)"/);
    if (singleImp) {
      imports.push({
        specifier: singleImp[1]!,
        resolvedPath: null,
        line: lineNum,
        namedImports: [],
        isTypeOnly: false,
      });
    }

    const funcMatch = line.match(/^func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)\s*([^{]*)\{/);
    if (funcMatch) {
      const name = funcMatch[1]!;
      const exported = /^[A-Z]/.test(name);
      const returnType = funcMatch[3]?.trim() || undefined;
      const params: ParamInfo[] = funcMatch[2]!
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((p) => {
          const parts = p.split(/\s+/);
          return {
            name: parts[0] ?? p,
            type: parts.slice(1).join(" ") || "any",
            optional: false,
            hasDefault: false,
          };
        });
      symbols.push({
        name,
        kind: "function",
        exported,
        params,
        returnType,
        signature: formatSignature(name, params, returnType, false),
        line: lineNum,
        endLine: lineNum,
      });
    }
  });

  return { imports, symbols };
}

function analyzeRustFile(
  filePath: string,
  content: string,
  allFilesSet: Set<string>
): { imports: ImportInfo[]; symbols: SymbolInfo[] } {
  const imports: ImportInfo[] = [];
  const symbols: SymbolInfo[] = [];
  const lines = content.split(/\r?\n/);
  const dir = path.posix.dirname(normalizePath(filePath));

  const resolveRustMod = (modPath: string): string | null => {
    const clean = modPath
      .replace(/^crate::/, "src/")
      .replace(/^super::/, `${path.posix.dirname(dir)}/`)
      .replace(/^self::/, `${dir}/`)
      .replace(/::/g, "/");
    const segments = clean.split("/");
    // Try full path, then parent module (when last segment is an imported symbol)
    const tries = [clean, segments.slice(0, -1).join("/")];
    for (const t of tries) {
      if (!t) continue;
      for (const cand of [`${t}.rs`, `${t}/mod.rs`, `src/${t}.rs`, `src/${t}/mod.rs`]) {
        const norm = normalizePath(path.posix.normalize(cand));
        if (allFilesSet.has(norm)) return norm;
      }
    }
    return null;
  };

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const trimmed = line.trim();

    // `use crate::foo::bar;` or `use super::baz;`
    const useMatch = trimmed.match(/^(?:pub\s+)?use\s+([^;{]+)(?:\{([^}]+)\})?;/);
    if (useMatch) {
      const base = useMatch[1]!.trim().replace(/::$/, "");
      const named = useMatch[2]
        ? useMatch[2].split(",").map((s) => s.trim()).filter(Boolean)
        : [base.split("::").pop() ?? base];
      imports.push({
        specifier: base,
        resolvedPath: resolveRustMod(base),
        line: lineNum,
        namedImports: named,
        isTypeOnly: false,
      });
      return;
    }

    // `mod foo;`
    const modMatch = trimmed.match(/^(?:pub\s+)?mod\s+(\w+)\s*;/);
    if (modMatch) {
      const modName = modMatch[1]!;
      const resolved =
        resolveRustMod(`${dir}/${modName}`) ??
        resolveRustMod(`src/${modName}`);
      imports.push({
        specifier: modName,
        resolvedPath: resolved,
        line: lineNum,
        namedImports: [modName],
        isTypeOnly: false,
      });
      return;
    }

    // `pub async fn foo(a: i64, b: &str) -> Result<...>`
    const fnMatch = trimmed.match(/^(pub(?:\([^)]*\))?\s+)?(async\s+)?fn\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*\(([^)]*)\)(?:\s*->\s*([^{;]+))?/);
    if (fnMatch) {
      const exported = Boolean(fnMatch[1]);
      const isAsync = Boolean(fnMatch[2]);
      const name = fnMatch[3]!;
      const rawParams = fnMatch[4]!.trim();
      const returnType = fnMatch[5]?.trim();
      const params: ParamInfo[] = rawParams
        ? rawParams
            .split(",")
            .map((p) => p.trim())
            .filter((p) => p && !/^&?(?:mut\s+)?self$/.test(p))
            .map((p) => {
              const colonIdx = p.indexOf(":");
              if (colonIdx === -1) {
                return { name: p, type: "unknown", optional: false, hasDefault: false };
              }
              return {
                name: p.slice(0, colonIdx).trim().replace(/^mut\s+/, ""),
                type: p.slice(colonIdx + 1).trim(),
                optional: p.slice(colonIdx + 1).trim().startsWith("Option<"),
                hasDefault: false,
              };
            })
        : [];
      symbols.push({
        name,
        kind: "function",
        exported,
        params,
        returnType,
        isAsync,
        signature: formatSignature(name, params, returnType, isAsync),
        line: lineNum,
        endLine: lineNum,
      });
      return;
    }

    const structMatch = trimmed.match(/^pub\s+(struct|enum|trait)\s+([A-Za-z_]\w*)/);
    if (structMatch) {
      const kind = structMatch[1] === "enum" ? "enum" : structMatch[1] === "trait" ? "interface" : "class";
      const name = structMatch[2]!;
      symbols.push({
        name,
        kind,
        exported: true,
        params: [],
        signature: `pub ${structMatch[1]} ${name}`,
        line: lineNum,
        endLine: lineNum,
      });
    }
  });

  return { imports, symbols };
}

export function analyzeFileContent(
  relPath: string,
  content: string,
  allFilesSet: Set<string>,
  aliases?: PathAliasConfig
): FileAnalysis {
  const norm = normalizePath(relPath);
  const language = detectLanguage(norm);
  let imports: ImportInfo[] = [];
  let symbols: SymbolInfo[] = [];

  if (language === "typescript" || language === "javascript") {
    const res = analyzeTypeScriptFile(norm, content, allFilesSet, aliases);
    imports = res.imports;
    symbols = res.symbols;
  } else if (language === "python") {
    const res = analyzePythonFile(norm, content, allFilesSet);
    imports = res.imports;
    symbols = res.symbols;
  } else if (language === "go") {
    const res = analyzeGoFile(norm, content, allFilesSet);
    imports = res.imports;
    symbols = res.symbols;
  } else if (language === "rust") {
    const res = analyzeRustFile(norm, content, allFilesSet);
    imports = res.imports;
    symbols = res.symbols;
  }

  return {
    path: norm,
    language,
    imports,
    symbols,
    sideEffects: detectSideEffects(norm, content),
    isTestFile: isTestFilePath(norm),
    isEntrypoint: isLikelyEntrypoint(norm, content),
    lineCount: content.split(/\r?\n/).length,
  };
}

export function analyzeRepositoryFiles(
  repoRoot: string,
  relFiles: string[]
): Map<string, FileAnalysis> {
  const allFilesSet = new Set(relFiles.map(normalizePath));
  const aliases = loadPathAliases(repoRoot, allFilesSet);
  const analyses = new Map<string, FileAnalysis>();

  for (const rel of relFiles) {
    const norm = normalizePath(rel);
    const full = path.join(repoRoot, norm);
    let content: string;
    try {
      const stat = fs.statSync(full);
      if (stat.size > 2 * 1024 * 1024) continue; // skip huge generated bundles
      content = fs.readFileSync(full, "utf8");
    } catch {
      continue;
    }
    analyses.set(norm, analyzeFileContent(norm, content, allFilesSet, aliases));
  }

  return analyses;
}
