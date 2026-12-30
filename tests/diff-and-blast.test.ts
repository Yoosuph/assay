import { describe, expect, it } from "vitest";
import { analyzeFileContent } from "../src/core/ast-analyzer.js";
import { computeBlastRadius } from "../src/core/blast-radius.js";
import { parseUnifiedDiff } from "../src/core/diff-parser.js";
import type { FileAnalysis } from "../src/types.js";

describe("parseUnifiedDiff", () => {
  it("parses added, modified, and removed lines with accurate line numbers", () => {
    const sample = [
      "diff --git a/src/math.ts b/src/math.ts",
      "index 1111111..2222222 100644",
      "--- a/src/math.ts",
      "+++ b/src/math.ts",
      "@@ -2,4 +2,5 @@ export function add(a: number, b: number) {",
      "   const x = a;",
      "-  return x + b;",
      "+  if (x < 0) throw new Error('negative');",
      "+  return x + b;",
      " }",
    ].join("\n");

    const parsed = parseUnifiedDiff(sample);
    expect(parsed).toHaveLength(1);
    const f = parsed[0]!;
    expect(f.path).toBe("src/math.ts");
    expect(f.status).toBe("modified");
    expect(f.additions).toBe(2);
    expect(f.deletions).toBe(1);
    expect(f.addedLineNumbers.has(3)).toBe(true);
    expect(f.addedLineNumbers.has(4)).toBe(true);
    expect(f.removedLineNumbers.has(3)).toBe(true);
  });
});

describe("analyzeFileContent (multi-language)", () => {
  it("extracts TS imports, exported functions, routes, and side effects", () => {
    const allFiles = new Set(["src/db/repo.ts", "src/routes/users.ts"]);
    const code = `
      import { getUser } from "../db/repo.js";
      export async function fetchProfile(userId: string): Promise<string> {
        const res = await fetch("https://example.com/" + userId);
        return res.text();
      }
      app.get("/api/users/:id", (req, res) => res.json(getUser(req.params.id)));
    `;
    const analysis = analyzeFileContent("src/routes/users.ts", code, allFiles);
    expect(analysis.language).toBe("typescript");
    expect(analysis.imports[0]?.resolvedPath).toBe("src/db/repo.ts");
    expect(analysis.symbols.some((s) => s.name === "fetchProfile" && s.exported)).toBe(true);
    expect(analysis.symbols.some((s) => s.kind === "route" && s.name === "GET /api/users/:id")).toBe(true);
    expect(analysis.sideEffects).toContain("network");
    expect(analysis.isEntrypoint).toBe(true);
  });

  it("extracts Python and Go symbols and imports", () => {
    const files = new Set(["app/db.py", "app/service.py", "pkg/auth.go"]);
    const py = analyzeFileContent(
      "app/service.py",
      "from app.db import query_user\ndef get_account(user_id: str) -> dict:\n    return query_user(user_id)\n",
      files
    );
    expect(py.language).toBe("python");
    expect(py.imports[0]?.resolvedPath).toBe("app/db.py");
    expect(py.symbols[0]?.name).toBe("get_account");

    const go = analyzeFileContent(
      "pkg/auth.go",
      'package auth\nimport "net/http"\nfunc VerifyToken(token string) bool {\n return true\n}\n',
      files
    );
    expect(go.language).toBe("go");
    expect(go.symbols[0]?.name).toBe("VerifyToken");
    expect(go.symbols[0]?.exported).toBe(true);
  });
});

describe("computeBlastRadius", () => {
  it("computes direct & transitive reverse dependents and detects deleted assertions", () => {
    const allFiles = new Set([
      "src/db/repo.ts",
      "src/services/order.ts",
      "src/routes/orderRoute.ts",
      "tests/order.test.ts",
    ]);

    const analyses = new Map<string, FileAnalysis>([
      ["src/db/repo.ts", analyzeFileContent("src/db/repo.ts", "export const q = () => 'SELECT * FROM orders';", allFiles)],
      [
        "src/services/order.ts",
        analyzeFileContent("src/services/order.ts", 'import { q } from "../db/repo.js"; export const run = () => q();', allFiles),
      ],
      [
        "src/routes/orderRoute.ts",
        analyzeFileContent(
          "src/routes/orderRoute.ts",
          'import { run } from "../services/order.js"; app.post("/orders", () => run());',
          allFiles
        ),
      ],
      [
        "tests/order.test.ts",
        analyzeFileContent("tests/order.test.ts", 'import { run } from "../src/services/order.js";', allFiles),
      ],
    ]);

    const diff = parseUnifiedDiff(
      [
        "diff --git a/src/db/repo.ts b/src/db/repo.ts",
        "--- a/src/db/repo.ts",
        "+++ b/src/db/repo.ts",
        "@@ -1,1 +1,1 @@",
        "-export const q = () => 'SELECT 1';",
        "+export const q = () => 'SELECT * FROM orders';",
        "diff --git a/tests/order.test.ts b/tests/order.test.ts",
        "--- a/tests/order.test.ts",
        "+++ b/tests/order.test.ts",
        "@@ -1,3 +1,2 @@",
        "-expect(run()).toBe(1);",
        "-expect(run()).toBeDefined();",
        "+it.skip('broken test', () => {});",
      ].join("\n")
    );

    const blast = computeBlastRadius(diff, analyses);
    expect(blast.directDependents).toEqual(["src/services/order.ts"]);
    expect(blast.transitiveDependents).toEqual(["src/routes/orderRoute.ts"]);
    expect(blast.impactedEntrypoints).toContain("src/routes/orderRoute.ts");
    expect(blast.circularTestWarnings.some((w) => w.kind === "deleted-assertions")).toBe(true);
    expect(blast.circularTestWarnings.some((w) => w.kind === "skipped-tests")).toBe(true);
  });
});
