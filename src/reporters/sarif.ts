import type { AssayReport, Severity } from "../types.js";

function toSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

/**
 * Formats an AssayReport as valid SARIF v2.1.0 for GitHub Code Scanning and IDE integrations.
 */
export function formatSarifReport(report: AssayReport): string {
  const rulesMap = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; help?: { text: string } }
  >();
  const results: Array<Record<string, unknown>> = [];

  for (const v of report.guardrails) {
    if (!rulesMap.has(v.ruleId)) {
      rulesMap.set(v.ruleId, {
        id: v.ruleId,
        name: v.ruleName,
        shortDescription: { text: v.ruleName },
        help: v.remediation ? { text: v.remediation } : undefined,
      });
    }
    results.push({
      ruleId: v.ruleId,
      level: toSarifLevel(v.severity),
      message: { text: v.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: v.file },
            region: {
              startLine: Math.max(1, v.line),
              startColumn: v.column ?? 1,
            },
          },
        },
      ],
    });
  }

  for (const a of report.assumptions) {
    const ruleId = `assay/assumption/${a.category}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: `Implicit assumption (${a.category})`,
        shortDescription: { text: `Implicit behavioral assumption in category ${a.category}` },
      });
    }
    results.push({
      ruleId,
      level: toSarifLevel(a.severity),
      message: { text: `${a.title}: ${a.assumption} (Failure mode: ${a.failureMode})` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: a.file },
            region: { startLine: Math.max(1, a.line) },
          },
        },
      ],
    });
  }

  for (const b of report.apiBreakages) {
    const ruleId = `assay/api-contract/${b.kind}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: `API contract breakage (${b.kind})`,
        shortDescription: { text: `Breaking change detected in exported API contract` },
      });
    }
    results.push({
      ruleId,
      level: toSarifLevel(b.severity),
      message: { text: `${b.message} (${b.before} -> ${b.after})` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: b.file },
            region: { startLine: Math.max(1, b.line) },
          },
        },
      ],
    });
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Assay",
            version: report.version,
            informationUri: "https://github.com/assay-dev/assay",
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
