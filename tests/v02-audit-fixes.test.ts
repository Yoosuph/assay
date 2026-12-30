import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runAssay } from "../src/engine.js";

const CLI_PATH = path.resolve("dist/cli.js");
const DEMO_DIR = path.resolve("examples/fintech-api");
const tempDirs: string[] = [];

function createTempGitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-v02-"));
  tempDirs.push(dir);
  execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@assay.dev"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Assay Test"], { cwd: dir, stdio: "ignore" });
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v0.2.0 audit fixes & improvements", () => {
  it("uses git merge-base for --base so upstream commits on main do not pollute feature branch checks", async () => {
    const dir = createTempGitRepo();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src/shared.ts"), "export function keep(a: number): number { return a; }\n");
    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "base commit"], { cwd: dir, stdio: "ignore" });

    // Create feature branch
    execFileSync("git", ["checkout", "-b", "feature/clean"], { cwd: dir, stdio: "ignore" });
    fs.writeFileSync(path.join(dir, "src/feature.ts"), "export function feat(x: number): number { return x + 1; }\n");
    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "feature commit"], { cwd: dir, stdio: "ignore" });

    // Meanwhile, main advances with an unrelated export on main!
    execFileSync("git", ["checkout", "main"], { cwd: dir, stdio: "ignore" });
    fs.writeFileSync(
      path.join(dir, "src/upstreamOnly.ts"),
      "export function upstreamNew(z: string): string { return z; }\n"
    );
    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "upstream commit on main"], { cwd: dir, stdio: "ignore" });

    // Switch back to feature/clean and diff against main
    execFileSync("git", ["checkout", "feature/clean"], { cwd: dir, stdio: "ignore" });
    const report = await runAssay({ cwd: dir, baseRef: "main" });

    // Only src/feature.ts should appear in diff; upstreamOnly.ts must NOT be falsely flagged as deleted!
    expect(report.diffFiles.map((d) => d.path)).toEqual(["src/feature.ts"]);
    expect(report.apiBreakages).toHaveLength(0);
  });

  it("resolves tsconfig.json path aliases (@/*) and workspace packages in blast radius and boundary rules", async () => {
    const dir = createTempGitRepo();
    fs.mkdirSync(path.join(dir, "src/db"), { recursive: true });
    fs.mkdirSync(path.join(dir, "src/ui"), { recursive: true });
    fs.mkdirSync(path.join(dir, "src/routes"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          baseUrl: ".",
          paths: {
            "@/*": ["./src/*"],
          },
        },
      })
    );
    fs.writeFileSync(
      path.join(dir, ".assay.yml"),
      [
        "version: 1",
        "preset: minimal",
        "rules:",
        "  - id: arch/no-ui-to-db",
        "    name: UI must not import DB even via @/ alias",
        "    type: boundary",
        "    severity: high",
        "    from: ['src/ui/**']",
        "    disallow: ['src/db/**']",
      ].join("\n")
    );

    fs.writeFileSync(path.join(dir, "src/db/client.ts"), "export const query = () => [];\n");
    fs.writeFileSync(
      path.join(dir, "src/ui/View.ts"),
      'import { query } from "@/db/client";\nexport const render = () => query();\n'
    );
    fs.writeFileSync(
      path.join(dir, "src/routes/page.ts"),
      'import { render } from "@/ui/View";\nexport const handler = () => render();\n'
    );

    const report = await runAssay({ cwd: dir, files: ["src/db/client.ts", "src/ui/View.ts"] });

    // Boundary rule catches `@/db/client` resolving to `src/db/client.ts`!
    expect(report.guardrails.some((g) => g.ruleId === "arch/no-ui-to-db")).toBe(true);
    // Blast radius traces src/db/client.ts -> src/ui/View.ts -> src/routes/page.ts across `@/*` aliases!
    expect(report.blastRadius.nodes.some((n) => n.file === "src/routes/page.ts")).toBe(true);
  });

  it("catches multi-line SQL interpolation and Python/Go/Rust function-scoped require-pattern violations", async () => {
    const dir = createTempGitRepo();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, ".assay.yml"),
      [
        "version: 1",
        "preset: recommended",
        "rules:",
        "  - id: sec/py-tenant-scope",
        "    name: Every Python query function must check tenant_id",
        "    type: require-pattern",
        "    severity: critical",
        "    files: ['src/**/*.py']",
        "    when: 'SELECT\\s+'",
        "    require: 'tenant_id'",
        "    scope: function",
      ].join("\n")
    );

    // Function 1 has tenant_id, Function 2 forgets tenant_id in the SAME Python file!
    fs.writeFileSync(
      path.join(dir, "src/repo.py"),
      [
        "def get_safe(db, tenant_id, item_id):",
        '    return db.execute("SELECT * FROM items WHERE tenant_id = %s AND id = %s", (tenant_id, item_id))',
        "",
        "def get_unsafe_leak(db, item_id):",
        '    return db.execute("SELECT * FROM items WHERE id = %s", (item_id,))',
      ].join("\n")
    );

    // Multi-line SQL template literal in TypeScript
    fs.writeFileSync(
      path.join(dir, "src/multiSql.ts"),
      [
        "export function unsafeLookup(db: any, userId: string) {",
        "  const sql = `",
        "    SELECT id, email",
        "    FROM users",
        "    WHERE id = '${userId}'",
        "  `;",
        "  return db.query(sql);",
        "}",
      ].join("\n")
    );

    const report = await runAssay({ cwd: dir, allFiles: true });
    expect(
      report.guardrails.some((v) => v.ruleId === "sec/py-tenant-scope" && v.file === "src/repo.py" && v.line === 4)
    ).toBe(true);
    expect(
      report.guardrails.some((v) => v.ruleId === "assay/no-raw-sql-interpolation" && v.file === "src/multiSql.ts")
    ).toBe(true);
  });

  it("supports inline `assay-ignore` suppressions and audits newly added suppressions in the Comprehension Gate", async () => {
    const dir = createTempGitRepo();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(path.join(dir, "src/clean.ts"), "export const x = 1;\n");
    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: dir, stdio: "ignore" });

    fs.writeFileSync(
      path.join(dir, "src/cleanup.ts"),
      [
        "export function bestEffortCleanup(fn: () => void) {",
        "  // assay-ignore assay/no-empty-catch: intentional best-effort temp file cleanup",
        "  try { fn(); } catch {}",
        "}",
      ].join("\n")
    );

    const report = await runAssay({ cwd: dir });
    expect(report.guardrails.some((v) => v.ruleId === "assay/no-empty-catch")).toBe(false);
    expect(report.summary.suppressedCount).toBe(1);
    expect(
      report.comprehensionChecklist.some((c) => c.category.includes("assay-ignore") && c.priority === "must-verify")
    ).toBe(true);
  });

  it("detects param-removed and barrel re-export removals while allowing optional interface field additions", async () => {
    const dir = createTempGitRepo();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "src/api.ts"),
      [
        "export interface UserDto {",
        "  id: string;",
        "}",
        "export function charge(amount: number, currency: string): boolean {",
        "  return amount > 0 && Boolean(currency);",
        "}",
      ].join("\n")
    );
    fs.writeFileSync(path.join(dir, "src/index.ts"), 'export { charge, type UserDto } from "./api.js";\nexport { helper } from "./helper.js";\n');
    fs.writeFileSync(path.join(dir, "src/helper.ts"), "export const helper = 42;\n");

    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "v1 api"], { cwd: dir, stdio: "ignore" });

    // v2: Add OPTIONAL field to UserDto (backwards-compatible!), remove `currency` param from `charge` (breaking!), and drop `helper` from barrel `index.ts` (breaking!)
    fs.writeFileSync(
      path.join(dir, "src/api.ts"),
      [
        "export interface UserDto {",
        "  id: string;",
        "  nickname?: string;",
        "}",
        "export function charge(amount: number): boolean {",
        "  return amount > 0;",
        "}",
      ].join("\n")
    );
    fs.writeFileSync(path.join(dir, "src/index.ts"), 'export { charge, type UserDto } from "./api.js";\n');

    const report = await runAssay({ cwd: dir });
    // Optional field addition on UserDto must NOT be flagged as breaking!
    expect(report.apiBreakages.some((b) => b.symbol === "UserDto")).toBe(false);
    // Removed parameter on charge MUST be flagged!
    expect(report.apiBreakages.some((b) => b.symbol === "charge" && b.kind === "param-removed")).toBe(true);
    // Removed barrel re-export `helper` MUST be flagged!
    expect(report.apiBreakages.some((b) => b.symbol === "helper" && b.kind === "removed-export")).toBe(true);
  });

  it("supports LSP Content-Length framing in MCP server and single-pass multi-output CLI flags", async () => {
    // 1. Test Content-Length framing on `assay mcp`
    const mcpReply = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_PATH, "mcp", "--cwd", DEMO_DIR], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let rawOut = Buffer.alloc(0);
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("Content-Length MCP timeout"));
      }, 10000);

      child.stdout.on("data", (chunk: Buffer) => {
        rawOut = Buffer.concat([rawOut, chunk]);
        const sep = rawOut.indexOf("\r\n\r\n");
        if (sep !== -1) {
          const hdr = rawOut.subarray(0, sep).toString("ascii");
          const m = hdr.match(/Content-Length:\s*(\d+)/i);
          if (m) {
            const len = Number.parseInt(m[1]!, 10);
            if (rawOut.length >= sep + 4 + len) {
              clearTimeout(timer);
              const body = rawOut.subarray(sep + 4, sep + 4 + len).toString("utf8");
              child.kill("SIGTERM");
              resolve(JSON.parse(body) as Record<string, unknown>);
            }
          }
        }
      });

      const reqJson = JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" });
      child.stdin.write(`Content-Length: ${Buffer.byteLength(reqJson)}\r\n\r\n${reqJson}`);
    });

    expect(mcpReply.id).toBe(99);
    expect(mcpReply.result).toEqual({});

    // 2. Test single-pass multi-output CLI (--json, --markdown, --sarif, --html in 1 invocation)
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-multi-out-"));
    tempDirs.push(outDir);
    const jsonPath = path.join(outDir, "r.json");
    const mdPath = path.join(outDir, "r.md");
    const sarifPath = path.join(outDir, "r.sarif");
    const htmlPath = path.join(outDir, "r.html");

    try {
      execFileSync(process.execPath, [
        CLI_PATH,
        "check",
        "--cwd",
        DEMO_DIR,
        "--all",
        "--json",
        jsonPath,
        "--markdown",
        mdPath,
        "--sarif",
        sarifPath,
        "--html",
        htmlPath,
      ]);
    } catch {
      // Expected exit code 1 (BLOCK) on fintech-api demo
    }

    expect(fs.existsSync(jsonPath)).toBe(true);
    expect(fs.existsSync(mdPath)).toBe(true);
    expect(fs.existsSync(sarifPath)).toBe(true);
    expect(fs.existsSync(htmlPath)).toBe(true);
  });
});
