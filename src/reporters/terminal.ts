import type { AssayReport, Severity } from "../types.js";

const useColor = process.stdout.isTTY !== false && !process.env.NO_COLOR;

const c = {
  reset: useColor ? "\x1b[0m" : "",
  bold: useColor ? "\x1b[1m" : "",
  dim: useColor ? "\x1b[2m" : "",
  red: useColor ? "\x1b[31m" : "",
  green: useColor ? "\x1b[32m" : "",
  yellow: useColor ? "\x1b[33m" : "",
  blue: useColor ? "\x1b[34m" : "",
  magenta: useColor ? "\x1b[35m" : "",
  cyan: useColor ? "\x1b[36m" : "",
  bgRed: useColor ? "\x1b[41m\x1b[37m" : "",
  bgYellow: useColor ? "\x1b[43m\x1b[30m" : "",
  bgGreen: useColor ? "\x1b[42m\x1b[30m" : "",
};

function sevBadge(sev: Severity): string {
  switch (sev) {
    case "critical":
      return `${c.bgRed} CRIT ${c.reset}`;
    case "high":
      return `${c.red}${c.bold}[HIGH]${c.reset}`;
    case "medium":
      return `${c.yellow}[MED] ${c.reset}`;
    case "low":
      return `${c.cyan}[LOW] ${c.reset}`;
    case "info":
      return `${c.dim}[INFO]${c.reset}`;
  }
}

export function formatTerminalReport(report: AssayReport): string {
  const lines: string[] = [];
  const { summary } = report;

  const verdictStyle =
    summary.verdict === "BLOCK"
      ? `${c.bgRed} BLOCK ${c.reset}`
      : summary.verdict === "WARN"
        ? `${c.bgYellow} WARN ${c.reset}`
        : `${c.bgGreen} PASS ${c.reset}`;

  const gradeColor =
    summary.grade === "A" || summary.grade === "B"
      ? c.green
      : summary.grade === "C"
        ? c.yellow
        : c.red;

  lines.push("");
  lines.push(`${c.bold}${c.cyan}━━━ ASSAY VERIFICATION REPORT ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${c.reset}`);
  lines.push(
    `  Verdict: ${verdictStyle}   Grade: ${gradeColor}${c.bold}${summary.grade}${c.reset} (${summary.score}/100)   Target: ${c.dim}${report.target}${c.reset}`
  );
  const supInfo =
    summary.suppressedCount && summary.suppressedCount > 0
      ? `  |  Suppressed: ${summary.suppressedCount}`
      : "";
  lines.push(
    `  Files: ${report.diffFiles.length} changed (+${report.blastRadius.totalAdditions}/-${report.blastRadius.totalDeletions})  |  Blast radius: ${summary.blastRadiusFiles} files  |  Blocking: ${summary.blockingViolations}${supInfo}`
  );
  if (summary.mutationScore !== null) {
    lines.push(
      `  Mutation Score: ${summary.mutationScore >= 70 ? c.green : c.red}${c.bold}${summary.mutationScore}%${c.reset} (${report.mutation?.killed ?? 0} killed, ${report.mutation?.survived ?? 0} survived of ${report.mutation?.totalMutants ?? 0}${report.mutation?.durationMs ? ` in ${(report.mutation.durationMs / 1000).toFixed(2)}s` : ""})`
    );
  }
  lines.push(`${c.dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${c.reset}`);

  // 1. Guardrail Violations
  if (report.guardrails.length > 0) {
    lines.push("");
    lines.push(`${c.bold}${c.red}1. EXECUTABLE GUARDRAIL VIOLATIONS (${report.guardrails.length})${c.reset}`);
    for (const v of report.guardrails) {
      lines.push(`  ${sevBadge(v.severity)} ${c.bold}${v.file}:${v.line}${c.reset} ${c.dim}(${v.ruleId})${c.reset}`);
      lines.push(`         ${v.message}`);
      if (v.snippet) {
        lines.push(`         ${c.dim}> ${v.snippet}${c.reset}`);
      }
      if (v.remediation) {
        lines.push(`         ${c.green}Fix:${c.reset} ${v.remediation}`);
      }
    }
  }

  // 2. Breaking API / Contract Changes
  if (report.apiBreakages.length > 0) {
    lines.push("");
    lines.push(`${c.bold}${c.magenta}2. BREAKING API / CONTRACT CHANGES (${report.apiBreakages.length})${c.reset}`);
    for (const b of report.apiBreakages) {
      lines.push(`  ${sevBadge(b.severity)} ${c.bold}${b.file}:${b.line}${c.reset} — ${b.symbol}`);
      lines.push(`         ${b.message}`);
      lines.push(`         ${c.red}- ${b.before}${c.reset}`);
      lines.push(`         ${c.green}+ ${b.after}${c.reset}`);
    }
  }

  // 3. Implicit Assumptions
  if (report.assumptions.length > 0) {
    lines.push("");
    lines.push(`${c.bold}${c.yellow}3. SURFACED IMPLICIT ASSUMPTIONS (${report.assumptions.length})${c.reset}`);
    for (const a of report.assumptions) {
      const tag = a.source === "llm" ? `${c.magenta}[LLM]${c.reset} ` : "";
      lines.push(`  ${sevBadge(a.severity)} ${tag}${c.bold}${a.file}:${a.line}${c.reset} — ${a.title}`);
      lines.push(`         ${c.yellow}Assumes:${c.reset} ${a.assumption}`);
      lines.push(`         ${c.dim}Risk:    ${a.failureMode}${c.reset}`);
      if (a.snippet) {
        lines.push(`         ${c.dim}> ${a.snippet}${c.reset}`);
      }
    }
  }

  // 4. Blast Radius & Side Effects
  const activeSideEffects = Object.entries(report.blastRadius.touchedSideEffects).filter(
    ([, files]) => files.length > 0
  );
  if (
    activeSideEffects.length > 0 ||
    report.blastRadius.directDependents.length > 0 ||
    report.blastRadius.circularTestWarnings.length > 0
  ) {
    lines.push("");
    lines.push(`${c.bold}${c.blue}4. BLAST RADIUS & SIDE EFFECTS${c.reset}`);
    if (activeSideEffects.length > 0) {
      lines.push(
        `  Touched side effects: ${activeSideEffects.map(([k, f]) => `${c.cyan}${k}${c.reset}(${f.length})`).join(", ")}`
      );
    }
    if (report.blastRadius.directDependents.length > 0) {
      lines.push(
        `  Direct dependents (${report.blastRadius.directDependents.length}): ${report.blastRadius.directDependents.slice(0, 8).join(", ")}`
      );
    }
    if (report.blastRadius.transitiveDependents.length > 0) {
      lines.push(
        `  Transitive dependents (${report.blastRadius.transitiveDependents.length}): ${report.blastRadius.transitiveDependents.slice(0, 6).join(", ")}`
      );
    }
    if (report.blastRadius.impactedEntrypoints.length > 0) {
      lines.push(
        `  ${c.yellow}Impacted entrypoints:${c.reset} ${report.blastRadius.impactedEntrypoints.join(", ")}`
      );
    }
    for (const w of report.blastRadius.circularTestWarnings) {
      lines.push(`  ${sevBadge(w.severity)} ${c.bold}Verification integrity (${w.file}):${c.reset} ${w.message}`);
    }
  }

  // 5. Spec Audit (Hybrid LLM)
  if (report.specAudit) {
    lines.push("");
    lines.push(
      `${c.bold}${c.magenta}5. HYBRID SPEC & SEMANTIC AUDIT (${report.specAudit.provider}/${report.specAudit.model})${c.reset}`
    );
    lines.push(`  ${report.specAudit.summary}`);
    if (report.specAudit.error) {
      lines.push(`  ${c.red}Warning:${c.reset} ${report.specAudit.error}`);
    }
    for (const m of report.specAudit.mismatches) {
      lines.push(`  ${sevBadge(m.severity)} [${m.kind}] ${c.bold}${m.requirement}${c.reset}`);
      lines.push(`         ${m.detail}`);
    }
  }

  // 6. Adversarial Mutation Results
  if (report.mutation) {
    lines.push("");
    lines.push(`${c.bold}${c.cyan}6. ADVERSARIAL MUTATION & PROBES${c.reset}`);
    if (report.mutation.skippedReason) {
      lines.push(`  ${c.dim}${report.mutation.skippedReason}${c.reset}`);
    } else {
      const dur = report.mutation.durationMs ? ` in ${(report.mutation.durationMs / 1000).toFixed(2)}s` : "";
      lines.push(
        `  Command: \`${report.mutation.testCommand}\`  |  Score: ${c.bold}${report.mutation.mutationScore}%${c.reset} (${report.mutation.killed} killed, ${report.mutation.survived} survived, ${report.mutation.timedOut} timeout${dur})`
      );
      if (report.mutation.targetedTestFiles && report.mutation.targetedTestFiles.length > 0) {
        lines.push(
          `  ${c.dim}Blast-radius targeted tests (${report.mutation.targetedTestFiles.length}): ${report.mutation.targetedTestFiles.slice(0, 6).join(", ")}${c.reset}`
        );
      }
      const survived = report.mutation.results.filter((r) => r.status === "survived");
      if (survived.length > 0) {
        lines.push(`  ${c.red}${c.bold}Survived mutants (tests passed despite broken logic!):${c.reset}`);
        for (const s of survived) {
          lines.push(
            `    • ${c.bold}${s.mutant.file}:${s.mutant.line}${c.reset} [${s.mutant.operator}] \`${s.mutant.original}\` -> \`${s.mutant.mutated}\``
          );
          lines.push(`      ${c.dim}${s.mutant.description}${c.reset}`);
        }
      }
    }
    if (report.mutation.probes.length > 0) {
      lines.push(`  Generated ${report.mutation.probes.length} adversarial edge-case test probe scaffold(s).`);
    }
  }

  // 7. Comprehension Gate Checklist
  if (report.comprehensionChecklist.length > 0) {
    lines.push("");
    lines.push(`${c.bold}${c.green}7. COMPREHENSION GATE CHECKLIST (Verify before merge)${c.reset}`);
    for (const item of report.comprehensionChecklist) {
      const pTag =
        item.priority === "must-verify"
          ? `${c.red}[MUST]${c.reset}`
          : item.priority === "should-verify"
            ? `${c.yellow}[SHOULD]${c.reset}`
            : `${c.dim}[CTX]${c.reset}`;
      lines.push(`  [ ] ${pTag} ${c.bold}${item.question}${c.reset}`);
      lines.push(`      ${c.dim}${item.evidence}${c.reset}`);
    }
  } else {
    lines.push("");
    lines.push(`  ${c.green}No blocking risks or unverified assumptions detected.${c.reset}`);
  }

  lines.push("");
  return lines.join("\n");
}
