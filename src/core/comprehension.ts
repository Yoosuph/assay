import type {
  ApiBreakage,
  AssaySummary,
  AssumptionFinding,
  BlastRadiusReport,
  ComprehensionItem,
  GuardrailViolation,
  MutationReport,
  RiskGrade,
  Severity,
  SideEffectCategory,
  SpecAuditReport,
  SuppressionEntry,
} from "../types.js";
import { severityMeetsThreshold } from "../config/loader.js";

/**
 * Generates targeted, diff-specific comprehension questions so engineers
 * verify real behavioral invariants instead of rubber-stamping AI diffs.
 */
export function buildComprehensionChecklist(params: {
  guardrails: GuardrailViolation[];
  assumptions: AssumptionFinding[];
  apiBreakages: ApiBreakage[];
  suppressions?: SuppressionEntry[];
  blastRadius: BlastRadiusReport;
  mutation?: MutationReport;
  specAudit?: SpecAuditReport;
}): ComprehensionItem[] {
  const { guardrails, assumptions, apiBreakages, suppressions, blastRadius, mutation, specAudit } = params;
  const items: ComprehensionItem[] = [];
  let idx = 0;

  const push = (item: Omit<ComprehensionItem, "id">) => {
    idx += 1;
    items.push({ id: `CHK-${String(idx).padStart(2, "0")}`, ...item });
  };

  // 0. Newly added or unjustified `assay-ignore` suppressions (prevents AI agents from silently hiding violations!)
  if (suppressions && suppressions.length > 0) {
    for (const sup of suppressions.filter((s) => s.isNewInDiff || !s.reason).slice(0, 4)) {
      push({
        priority: "must-verify",
        category: "Guardrail Suppression (assay-ignore)",
        question: `Approve inline \`assay-ignore\` suppression for \`${sup.ruleIds.join(", ")}\` at \`${sup.file}:${sup.line}\`?`,
        evidence: sup.reason
          ? `Justification given: "${sup.reason}" (suppressed ${sup.matchedCount} finding(s)).`
          : `No justification reason provided on \`assay-ignore\` comment (suppressed ${sup.matchedCount} finding(s)).`,
        file: sup.file,
        line: sup.line,
      });
    }
  }

  // 1. Critical/high guardrail violations
  for (const v of guardrails.filter((g) => g.severity === "critical" || g.severity === "high").slice(0, 5)) {
    push({
      priority: "must-verify",
      category: "Guardrail",
      question: `Why does \`${v.file}:${v.line}\` violate "${v.ruleName}", and how will this invariant be preserved?`,
      evidence: v.message,
      file: v.file,
      line: v.line,
    });
  }

  // 2. Breaking API / contract changes
  for (const brk of apiBreakages.slice(0, 4)) {
    push({
      priority: "must-verify",
      category: "API Contract",
      question: `Are all callers of \`${brk.symbol}\` updated or backwards-compatible with the signature change?`,
      evidence: `${brk.before} -> ${brk.after}`,
      file: brk.file,
      line: brk.line,
    });
  }

  // 3. High-severity silent assumptions
  for (const asm of assumptions.filter((a) => a.severity === "critical" || a.severity === "high").slice(0, 5)) {
    push({
      priority: "must-verify",
      category: "Silent Assumption",
      question: `Is the assumption "${asm.assumption}" guaranteed by upstream validation, and what happens if it fails?`,
      evidence: `${asm.title} — ${asm.failureMode}`,
      file: asm.file,
      line: asm.line,
    });
  }

  // 4. Spec mismatches from hybrid LLM audit
  if (specAudit && specAudit.mismatches.length > 0) {
    for (const m of specAudit.mismatches.slice(0, 4)) {
      push({
        priority: m.severity === "critical" || m.severity === "high" ? "must-verify" : "should-verify",
        category: "Spec Alignment",
        question: `Resolve spec ${m.kind}: "${m.requirement}"`,
        evidence: m.detail,
        file: m.file,
        line: m.line,
      });
    }
  }

  // 5. Survived mutants (concrete proof of untested branch/guard)
  if (mutation) {
    const survived = mutation.results.filter((r) => r.status === "survived");
    for (const s of survived.slice(0, 4)) {
      push({
        priority: "must-verify",
        category: "Untested Logic (Survived Mutant)",
        question: `If \`${s.mutant.original}\` at \`${s.mutant.file}:${s.mutant.line}\` were changed to \`${s.mutant.mutated}\`, your entire test suite still passes — is that behavior tested?`,
        evidence: `Mutant (${s.mutant.operator}) survived \`${mutation.testCommand}\`.`,
        file: s.mutant.file,
        line: s.mutant.line,
      });
    }
  }

  // 6. Circular testing warnings
  for (const w of blastRadius.circularTestWarnings.slice(0, 3)) {
    push({
      priority: w.severity === "high" ? "must-verify" : "should-verify",
      category: "Verification Integrity",
      question: `Confirm tests in or covering \`${w.file}\` validate real requirements rather than mirroring implementation assumptions.`,
      evidence: w.message,
      file: w.file,
    });
  }

  // 7. High-impact side effects
  const sensitiveEffects: Array<{ key: SideEffectCategory; prompt: string }> = [
    {
      key: "auth",
      prompt: "Trace an unauthenticated and cross-tenant request through the modified auth paths — is fail-closed enforced?",
    },
    {
      key: "money-billing",
      prompt: "Verify idempotency, rounding precision, and partial-failure rollback on the modified billing/ledger paths.",
    },
    {
      key: "schema-migration",
      prompt: "Is the database migration backwards-compatible with currently running app replicas during zero-downtime deploy?",
    },
    {
      key: "database",
      prompt: "Verify query tenant-scoping, indexing/query cost, and transaction boundaries on modified database paths.",
    },
  ];

  for (const se of sensitiveEffects) {
    const files = blastRadius.touchedSideEffects[se.key];
    if (files.length > 0) {
      push({
        priority: "should-verify",
        category: `Side Effect (${se.key})`,
        question: se.prompt,
        evidence: `Touched in: ${files.slice(0, 4).join(", ")}${files.length > 4 ? ` (+${files.length - 4} more)` : ""}`,
        file: files[0],
      });
    }
  }

  // 8. Broad blast radius
  if (blastRadius.impactedEntrypoints.length > 0 || blastRadius.directDependents.length >= 3) {
    push({
      priority: "context",
      category: "Blast Radius",
      question: `Review downstream impact across ${blastRadius.directDependents.length} direct and ${blastRadius.transitiveDependents.length} transitive dependent file(s).`,
      evidence:
        blastRadius.impactedEntrypoints.length > 0
          ? `Impacted entrypoints: ${blastRadius.impactedEntrypoints.slice(0, 5).join(", ")}`
          : `Direct dependents: ${blastRadius.directDependents.slice(0, 5).join(", ")}`,
    });
  }

  return items;
}

const PENALTY: Record<Severity, number> = {
  critical: 25,
  high: 14,
  medium: 6,
  low: 2,
  info: 0,
};

export function computeSummary(params: {
  guardrails: GuardrailViolation[];
  assumptions: AssumptionFinding[];
  apiBreakages: ApiBreakage[];
  suppressedCount?: number;
  blastRadius: BlastRadiusReport;
  mutation?: MutationReport;
  specAudit?: SpecAuditReport;
  comprehensionChecklist: ComprehensionItem[];
  failOn: Severity;
  minMutationScore?: number;
}): AssaySummary {
  const {
    guardrails,
    assumptions,
    apiBreakages,
    suppressedCount,
    blastRadius,
    mutation,
    specAudit,
    comprehensionChecklist,
    failOn,
    minMutationScore,
  } = params;

  let score = 100;

  for (const g of guardrails) score -= PENALTY[g.severity];
  for (const a of assumptions) score -= Math.ceil(PENALTY[a.severity] * 0.6);
  for (const b of apiBreakages) score -= PENALTY[b.severity];
  for (const w of blastRadius.circularTestWarnings) score -= PENALTY[w.severity];
  if (specAudit) {
    for (const m of specAudit.mismatches) score -= PENALTY[m.severity];
  }
  if (mutation && mutation.totalMutants > 0 && mutation.mutationScore < 100) {
    const gap = 100 - mutation.mutationScore;
    score -= Math.round(gap * 0.25);
  }

  score = Math.max(0, Math.min(100, score));

  const grade: RiskGrade =
    score >= 90 ? "A" : score >= 78 ? "B" : score >= 62 ? "C" : score >= 45 ? "D" : "F";

  const blockingGuardrails = guardrails.filter((g) => severityMeetsThreshold(g.severity, failOn)).length;
  const blockingApiBreaks = apiBreakages.filter((b) => severityMeetsThreshold(b.severity, failOn)).length;
  const blockingSpec =
    specAudit?.mismatches.filter((m) => severityMeetsThreshold(m.severity, failOn)).length ?? 0;
  const mutationBlocks =
    mutation &&
    mutation.totalMutants > 0 &&
    minMutationScore !== undefined &&
    mutation.mutationScore < minMutationScore
      ? 1
      : 0;

  const blockingViolations = blockingGuardrails + blockingApiBreaks + blockingSpec + mutationBlocks;

  const verdict: AssaySummary["verdict"] =
    blockingViolations > 0
      ? "BLOCK"
      : guardrails.length > 0 || assumptions.length > 0 || apiBreakages.length > 0 || blastRadius.circularTestWarnings.length > 0
        ? "WARN"
        : "PASS";

  return {
    verdict,
    grade,
    score,
    blockingViolations,
    totalViolations: guardrails.length,
    totalAssumptions: assumptions.length,
    totalApiBreakages: apiBreakages.length,
    suppressedCount: suppressedCount ?? 0,
    blastRadiusFiles:
      blastRadius.changedFiles.length +
      blastRadius.directDependents.length +
      blastRadius.transitiveDependents.length,
    mutationScore: mutation && mutation.totalMutants > 0 ? mutation.mutationScore : null,
    comprehensionItemsCount: comprehensionChecklist.length,
  };
}
