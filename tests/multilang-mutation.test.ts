import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeFileContent } from "../src/core/ast-analyzer.js";
import { detectAssumptions } from "../src/core/assumptions.js";
import { generateMutantsForFile, runMutationTesting } from "../src/redteam/mutator.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Rust analysis and assumptions", () => {
  it("parses Rust crate imports, exported symbols, and flags .unwrap() and unsafe blocks", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-rust-"));
    tempDirs.push(dir);
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    const repoCode = `pub fn fetch_record(id: i64) -> Option<String> { Some(id.to_string()) }\n`;
    const serviceCode = [
      "use crate::repo::fetch_record;",
      "",
      "pub struct TransferResult { pub ok: bool }",
      "",
      "pub fn approve_transfer(amount: i64, id: i64) -> bool {",
      "    let rec = fetch_record(id).unwrap();",
      "    unsafe { let _ = rec.len(); }",
      "    if amount <= 0 {",
      "        return false;",
      "    }",
      "    amount > 10000",
      "}",
      "",
      "#[cfg(test)]",
      "mod tests {",
      "    #[test]",
      "    fn sample() { assert!(1 < 2); }",
      "}",
    ].join("\n");

    fs.writeFileSync(path.join(dir, "src/repo.rs"), repoCode);
    fs.writeFileSync(path.join(dir, "src/service.rs"), serviceCode);

    const allFiles = new Set(["src/repo.rs", "src/service.rs"]);
    const analysis = analyzeFileContent("src/service.rs", serviceCode, allFiles);
    expect(analysis.language).toBe("rust");
    expect(analysis.imports[0]?.resolvedPath).toBe("src/repo.rs");
    expect(analysis.symbols.some((s) => s.name === "approve_transfer" && s.exported)).toBe(true);
    expect(analysis.symbols.some((s) => s.name === "TransferResult" && s.exported)).toBe(true);

    const assumptions = detectAssumptions({
      repoRoot: dir,
      targetFiles: ["src/service.rs"],
      diffFiles: [],
      scopeToDiffLines: false,
    });
    expect(assumptions.some((a) => a.title.includes(".unwrap()"))).toBe(true);
    expect(assumptions.some((a) => a.title.includes("unsafe"))).toBe(true);

    // Rust mutator should mutate production lines while skipping #[cfg(test)]
    const mutants = generateMutantsForFile("src/service.rs", serviceCode);
    expect(mutants.some((m) => m.operator === "guard-bypass" && m.line === 8)).toBe(true);
    expect(mutants.some((m) => m.operator === "boundary-lte-lt" && m.line === 8)).toBe(true);
    expect(mutants.some((m) => m.operator === "boundary-gt-gte" && m.line === 11)).toBe(true);
    expect(mutants.every((m) => m.line < 14)).toBe(true);
  });
});

describe("Multi-language structural mutation generation (Python, Go)", () => {
  it("skips comments/strings in Python and Go, and mutates Go error checks without breaking init statements", () => {
    const goCode = [
      "package billing",
      "",
      "// comment with a <= b should not be mutated",
      "func Check(amount int, err error) bool {",
      '    msg := "amount <= 0 && true"',
      "    _ = msg",
      "    if err != nil {",
      "        return false",
      "    }",
      "    if x := amount; x > 100 {",
      "        return true",
      "    }",
      "    return amount > 0 && amount <= 1000",
      "}",
    ].join("\n");

    const goMutants = generateMutantsForFile("billing.go", goCode);
    // Line 3 (comment) and line 5 (string) must never be mutated
    expect(goMutants.some((m) => m.line === 3 || m.line === 5)).toBe(false);
    // Line 7 (`if err != nil`) gets guard-bypass and equality-flip
    expect(goMutants.some((m) => m.line === 7 && m.operator === "guard-bypass")).toBe(true);
    expect(goMutants.some((m) => m.line === 7 && m.operator === "equality-flip")).toBe(true);
    // Line 10 (`if x := amount; x > 100`) must NOT get guard-bypass (would cause unused var compile error)
    expect(goMutants.some((m) => m.line === 10 && m.operator === "guard-bypass")).toBe(false);
    // Line 13 gets logical and boundary mutations
    expect(goMutants.some((m) => m.line === 13 && m.operator === "logical-and-or")).toBe(true);
  });

  it("executes real isolated sandbox mutation testing on a Python project using python3 unittest", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "assay-py-mut-"));
    tempDirs.push(dir);

    const pyProd = [
      '"""Billing fee rules with docstring x <= 0 that must not be mutated."""',
      "",
      "def calculate_fee(amount: int) -> int:",
      "    # comment: if amount < 0:",
      "    if amount <= 0:",
      '        raise ValueError("must be positive")',
      "    if amount > 10000:",
      "        return 500",
      "    return 10",
    ].join("\n");

    const pyTest = [
      "import unittest",
      "from billing import calculate_fee",
      "",
      "class TestBilling(unittest.TestCase):",
      "    def test_standard_fee(self):",
      "        self.assertEqual(calculate_fee(100), 10)",
      "    def test_high_value_fee(self):",
      "        self.assertEqual(calculate_fee(20000), 500)",
      "",
      'if __name__ == "__main__":',
      "    unittest.main()",
    ].join("\n");

    const prodPath = path.join(dir, "billing.py");
    fs.writeFileSync(prodPath, pyProd);
    fs.writeFileSync(path.join(dir, "test_billing.py"), pyTest);

    const report = await runMutationTesting({
      repoRoot: dir,
      diffFiles: [],
      targetFiles: ["billing.py"],
      testCommand: "python3 -m unittest discover -s . -p 'test_*.py'",
      maxMutants: 10,
      timeoutMs: 10000,
      scopeToDiffLines: false,
    });

    // Original file completely untouched
    expect(fs.readFileSync(prodPath, "utf8")).toBe(pyProd);
    expect(report.skippedReason).toBeUndefined();
    expect(report.totalMutants).toBeGreaterThanOrEqual(4);
    // `if amount > 10000` guard-bypass is KILLED by test_high_value_fee
    expect(report.killed).toBeGreaterThan(0);
    // `if amount <= 0` guard-bypass SURVIVES because no test checks negative/zero amounts!
    expect(report.survived).toBeGreaterThan(0);
    expect(report.results.some((r) => r.status === "survived" && r.mutant.line === 5)).toBe(true);
  });
});
