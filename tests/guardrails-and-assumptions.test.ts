import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runAssay } from "../src/engine.js";

const tempDirs: string[] = [];

function createTempGitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-test-repo-"));
  tempDirs.push(dir);
  execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@assay.dev"], { cwd: dir, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Assay Test"], { cwd: dir, stdio: "ignore" });
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("guardrails, assumptions, and API contract breakage detection", () => {
  it("catches boundary violations, tenant-scoping invariants, silent assumptions, and breaking API changes", async () => {
    const dir = createTempGitRepo();

    fs.mkdirSync(path.join(dir, "src", "db"), { recursive: true });
    fs.mkdirSync(path.join(dir, "src", "ui"), { recursive: true });
    fs.mkdirSync(path.join(dir, "src", "billing"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, ".assay.yml"),
      [
        "version: 1",
        "preset: recommended",
        "failOn: high",
        "rules:",
        "  - id: arch/no-ui-to-db",
        "    name: UI must not import DB",
        "    type: boundary",
        "    severity: high",
        "    from: ['src/ui/**']",
        "    disallow: ['src/db/**']",
        "  - id: sec/tenant-scope",
        "    name: Queries require tenantId",
        "    type: require-pattern",
        "    severity: critical",
        "    files: ['src/db/**/*.ts']",
        "    when: 'SELECT|\\.query\\('",
        "    require: 'tenantId'",
        "    scope: function",
      ].join("\n")
    );

    // Base commit with clean API
    fs.writeFileSync(
      path.join(dir, "src", "billing", "charge.ts"),
      `export function chargeCard(amountCents: number): number {\n  return amountCents;\n}\n`
    );
    fs.writeFileSync(
      path.join(dir, "src", "db", "store.ts"),
      `export function findInvoice(db: any, tenantId: string, id: string) {\n  return db.query("SELECT * FROM invoices WHERE tenant_id = $1 AND id = $2", [tenantId, id]);\n}\n`
    );
    execFileSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "initial clean commit"], { cwd: dir, stdio: "ignore" });

    // Now simulate an AI-generated working-tree change with subtle problems:
    // 1. Breaking API change (new required parameter) + float money math + silent currency default + empty catch
    fs.writeFileSync(
      path.join(dir, "src", "billing", "charge.ts"),
      [
        "export function chargeCard(amount: number, currency: string, mandatoryAuditTag: string): number {",
        "  const cur = currency || 'USD';",
        "  const fee = amount * 0.029;",
        "  try {",
        "    void cur;",
        "    void mandatoryAuditTag;",
        "  } catch {}",
        "  return amount + fee;",
        "}",
      ].join("\n")
    );

    // 2. Missing tenantId in new repository function
    fs.writeFileSync(
      path.join(dir, "src", "db", "store.ts"),
      [
        "export function findInvoice(db: any, tenantId: string, id: string) {",
        '  return db.query("SELECT * FROM invoices WHERE tenant_id = $1 AND id = $2", [tenantId, id]);',
        "}",
        "export function getAllInvoicesUnsafe(db: any) {",
        '  return db.query("SELECT * FROM invoices");',
        "}",
      ].join("\n")
    );

    // 3. Architectural boundary violation: UI imports DB
    fs.writeFileSync(
      path.join(dir, "src", "ui", "InvoiceView.ts"),
      'import { getAllInvoicesUnsafe } from "../db/store.js";\nexport const render = (db: any) => getAllInvoicesUnsafe(db);\n'
    );

    const report = await runAssay({ cwd: dir });

    expect(report.summary.verdict).toBe("BLOCK");
    expect(report.guardrails.some((v) => v.ruleId === "arch/no-ui-to-db")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "sec/tenant-scope")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "assay/no-empty-catch")).toBe(true);

    expect(report.apiBreakages.some((b) => b.symbol === "chargeCard" && b.kind === "param-added-required")).toBe(true);

    expect(report.assumptions.some((a) => a.title.includes("floating-point"))).toBe(true);
    expect(report.assumptions.some((a) => a.title.includes("currency"))).toBe(true);
    expect(report.comprehensionChecklist.length).toBeGreaterThan(0);
  });
});
