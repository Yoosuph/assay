import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runAssay } from "../src/engine.js";
import { formatHtmlReport } from "../src/reporters/html.js";
import { formatMarkdownReport } from "../src/reporters/markdown.js";
import { formatSarifReport } from "../src/reporters/sarif.js";

const DEMO_DIR = path.resolve("examples/fintech-api");

describe("end-to-end verification + isolated mutation red-team on examples/fintech-api", () => {
  it("runs guardrails, assumptions, isolated mutation testing, and hybrid mock spec audit without touching source files", async () => {
    const billingPath = path.join(DEMO_DIR, "src/services/billingService.js");
    const originalBillingContent = fs.readFileSync(billingPath, "utf8");

    const report = await runAssay({
      cwd: DEMO_DIR,
      allFiles: true,
      runRedteam: true,
      specPath: "spec.md",
      llmProvider: "mock",
      maxMutants: 8,
    });

    // Guarantee sandbox never modified workspace files
    expect(fs.readFileSync(billingPath, "utf8")).toBe(originalBillingContent);

    // Expect blocking verdict due to tenant isolation, SQL interpolation, UI->DB boundary, empty catch
    expect(report.summary.verdict).toBe("BLOCK");
    expect(report.guardrails.some((v) => v.ruleId === "arch/no-ui-to-db")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "security/tenant-scoped-queries")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "assay/no-raw-sql-interpolation")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "assay/no-empty-catch")).toBe(true);
    expect(report.guardrails.some((v) => v.ruleId === "assay/no-floating-fetch-timeout")).toBe(true);

    // Implicit assumptions
    expect(report.assumptions.some((a) => a.title.includes("floating-point"))).toBe(true);
    expect(report.assumptions.some((a) => a.title.includes("Math.random"))).toBe(true);

    // Isolated mutation testing proves happy-path tests miss guards (survived mutants > 0)
    expect(report.mutation).toBeDefined();
    expect(report.mutation!.skippedReason).toBeUndefined();
    expect(report.mutation!.totalMutants).toBeGreaterThan(0);
    expect(report.mutation!.survived).toBeGreaterThan(0);
    expect(report.mutation!.probes.length).toBeGreaterThan(0);

    // Hybrid mock spec audit flags missing idempotency key from spec.md
    expect(report.specAudit).toBeDefined();
    expect(report.specAudit!.mismatches.some((m) => m.kind === "missing-requirement")).toBe(true);

    // Reporters produce valid outputs
    const sarif = JSON.parse(formatSarifReport(report)) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]!.results.length).toBeGreaterThan(0);

    const md = formatMarkdownReport(report);
    expect(md).toContain("Assay Verification Report");
    expect(md).toContain("Comprehension Gate Checklist");

    const html = formatHtmlReport(report);
    expect(html).toContain("<!DOCTYPE html>");
    expect(html).toContain("Assay Verification Report");

    // Verify the embedded <script> block in the HTML report is syntactically valid JavaScript
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    expect(() => new Function(scriptMatch![1]!)).not.toThrow();
  });
});
