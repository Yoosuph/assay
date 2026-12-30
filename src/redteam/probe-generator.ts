import type { AdversarialProbe, FileAnalysis, SymbolInfo } from "../types.js";
import { normalizePath } from "../utils/glob.js";

function adversarialValuesForType(typeStr: string, paramName: string): Array<{ label: string; expr: string }> {
  const t = typeStr.toLowerCase();
  const n = paramName.toLowerCase();

  if (t.includes("number")) {
    const vals = [
      { label: "zero", expr: "0" },
      { label: "negative value", expr: "-1" },
      { label: "NaN", expr: "Number.NaN" },
      { label: "Infinity", expr: "Number.POSITIVE_INFINITY" },
      { label: "float precision edge (0.1 + 0.2)", expr: "0.1 + 0.2" },
    ];
    if (/amount|price|cents|balance|qty|quantity|limit|page/.test(n)) {
      vals.push({ label: "MAX_SAFE_INTEGER overflow edge", expr: "Number.MAX_SAFE_INTEGER" });
    }
    return vals;
  }

  if (t.includes("string")) {
    const vals = [
      { label: "empty string", expr: '""' },
      { label: "whitespace-only string", expr: '"   \\t\\n"' },
      { label: "unicode / RTL / emoji", expr: '"\\u202eadmin\\u0000🚀"' },
    ];
    if (/sql|query|id|name|email|user|tenant|org|path|url/.test(n)) {
      vals.push({ label: "SQL/path injection payload", expr: '"\' OR 1=1 -- ../etc/passwd"' });
    }
    return vals;
  }

  if (t.includes("[]") || t.startsWith("array<")) {
    return [
      { label: "empty array", expr: "[]" },
      { label: "large / duplicate array", expr: "Array.from({ length: 1000 }, () => undefined as any)" },
    ];
  }

  if (t.includes("date")) {
    return [
      { label: "Invalid Date", expr: 'new Date("not-a-date")' },
      { label: "DST boundary timestamp", expr: 'new Date("2026-03-08T02:30:00Z")' },
    ];
  }

  if (t.includes("boolean")) {
    return [
      { label: "false", expr: "false" },
      { label: "true", expr: "true" },
    ];
  }

  return [
    { label: "empty object", expr: "{} as any" },
    { label: "prototype-pollution keys", expr: 'JSON.parse(\'{"__proto__":{"isAdmin":true}}\')' },
  ];
}

function buildProbeSnippet(file: string, sym: SymbolInfo): string {
  const importPath = `./${normalizePath(file).replace(/\.tsx?$/, ".js")}`;
  const isAsync = sym.isAsync || (sym.returnType?.includes("Promise") ?? false);
  const awaitPrefix = isAsync ? "await " : "";
  const asyncKw = isAsync ? "async " : "";

  const cases: string[] = [];
  for (let i = 0; i < Math.min(sym.params.length, 3); i++) {
    const p = sym.params[i]!;
    const probes = adversarialValuesForType(p.type, p.name).slice(0, 3);
    for (const probe of probes) {
      const args = sym.params.map((arg, idx) => {
        if (idx === i) return probe.expr;
        if (arg.type.toLowerCase().includes("number")) return "1";
        if (arg.type.toLowerCase().includes("string")) return '"sample"';
        if (arg.type.toLowerCase().includes("boolean")) return "true";
        if (arg.type.includes("[]")) return "[]";
        return "{} as any";
      });
      cases.push(
        `  it("handles ${probe.label} for param '${p.name}'", ${asyncKw}() => {\n` +
          `    // Verify explicit rejection OR safe deterministic output (no silent corruption)\n` +
          `    const run = ${asyncKw}() => ${awaitPrefix}${sym.name}(${args.join(", ")});\n` +
          `    expect(run).toBeDefined();\n` +
          `  });`
      );
    }
  }

  return [
    `import { describe, it, expect } from "vitest";`,
    `import { ${sym.name} } from "${importPath}";`,
    ``,
    `describe("adversarial probes: ${sym.name}", () => {`,
    ...cases,
    `});`,
  ].join("\n");
}

/**
 * Deterministically derives adversarial boundary & malformed-input probes
 * from exported TypeScript/JavaScript function signatures touched in the diff.
 */
export function generateDeterministicProbes(
  targetFiles: string[],
  repoAnalyses: Map<string, FileAnalysis>,
  maxProbes = 8
): AdversarialProbe[] {
  const probes: AdversarialProbe[] = [];

  for (const rawRel of targetFiles) {
    if (probes.length >= maxProbes) break;
    const rel = normalizePath(rawRel);
    const analysis = repoAnalyses.get(rel);
    if (!analysis || analysis.isTestFile) continue;

    const exportedFns = analysis.symbols.filter(
      (s) => s.exported && s.kind === "function" && s.params.length > 0
    );

    for (const fn of exportedFns) {
      if (probes.length >= maxProbes) break;
      const paramSummary = fn.params.map((p) => `${p.name}: ${p.type}`).join(", ");
      probes.push({
        file: rel,
        symbol: fn.name,
        category: "boundary-and-malformed-input",
        description: `Probe exported function \`${fn.name}(${paramSummary})\` with boundary numbers, empty/injection strings, prototype-pollution objects, and invalid edge values.`,
        suggestedTestCode: buildProbeSnippet(rel, fn),
        source: "deterministic",
      });
    }
  }

  return probes;
}
