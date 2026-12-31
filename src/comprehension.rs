use crate::types::{
    ApiBreakage, AssaySummary, AssumptionFinding, BlastRadiusReport, ComprehensionItem,
    GuardrailViolation, MutationReport, RiskGrade, Severity, SpecAuditReport, SuppressionEntry,
};

pub fn build_comprehension_checklist(
    guardrails: &[GuardrailViolation],
    assumptions: &[AssumptionFinding],
    api_breakages: &[ApiBreakage],
    suppressions: &[SuppressionEntry],
    blast_radius: &BlastRadiusReport,
    mutation: Option<&MutationReport>,
    spec_audit: Option<&SpecAuditReport>,
) -> Vec<ComprehensionItem> {
    let mut items = Vec::new();
    let mut idx = 0usize;

    let mut push = |priority: &str,
                    category: &str,
                    question: String,
                    evidence: String,
                    file: Option<String>,
                    line: Option<usize>| {
        idx += 1;
        items.push(ComprehensionItem {
            id: format!("CHK-{idx:02}"),
            priority: priority.to_string(),
            category: category.to_string(),
            question,
            evidence,
            file,
            line,
        });
    };

    // 0. Newly added or unjustified `assay-ignore` suppressions
    for sup in suppressions
        .iter()
        .filter(|s| s.is_new_in_diff || s.reason.is_empty())
        .take(4)
    {
        let evidence = if !sup.reason.is_empty() {
            format!(
                "Justification given: \"{}\" (suppressed {} finding(s)).",
                sup.reason, sup.matched_count
            )
        } else {
            format!(
                "No justification reason provided on `assay-ignore` comment (suppressed {} finding(s)).",
                sup.matched_count
            )
        };
        push(
            "must-verify",
            "Guardrail Suppression (assay-ignore)",
            format!(
                "Approve inline `assay-ignore` suppression for `{}` at `{}:{}`?",
                sup.rule_ids.join(", "),
                sup.file,
                sup.line
            ),
            evidence,
            Some(sup.file.clone()),
            Some(sup.line),
        );
    }

    // 1. Critical/high guardrails
    for v in guardrails
        .iter()
        .filter(|g| g.severity == Severity::Critical || g.severity == Severity::High)
        .take(5)
    {
        push(
            "must-verify",
            "Guardrail",
            format!(
                "Why does `{}:{}` violate \"{}\", and how will this invariant be preserved?",
                v.file, v.line, v.rule_name
            ),
            v.message.clone(),
            Some(v.file.clone()),
            Some(v.line),
        );
    }

    // 2. Breaking API changes
    for brk in api_breakages.iter().take(4) {
        push(
            "must-verify",
            "API Contract",
            format!(
                "Are all callers of `{}` updated or backwards-compatible with the signature change?",
                brk.symbol
            ),
            format!("{} -> {}", brk.before, brk.after),
            Some(brk.file.clone()),
            Some(brk.line),
        );
    }

    // 3. High-severity silent assumptions
    for asm in assumptions
        .iter()
        .filter(|a| a.severity == Severity::Critical || a.severity == Severity::High)
        .take(5)
    {
        push(
            "must-verify",
            "Silent Assumption",
            format!(
                "Is the assumption \"{}\" guaranteed by upstream validation, and what happens if it fails?",
                asm.assumption
            ),
            format!("{} — {}", asm.title, asm.failure_mode),
            Some(asm.file.clone()),
            Some(asm.line),
        );
    }

    // 4. Spec mismatches
    if let Some(sa) = spec_audit {
        for m in sa.mismatches.iter().take(4) {
            let prio = if m.severity == Severity::Critical || m.severity == Severity::High {
                "must-verify"
            } else {
                "should-verify"
            };
            push(
                prio,
                "Spec Alignment",
                format!("Resolve spec {}: \"{}\"", m.kind, m.requirement),
                m.detail.clone(),
                m.file.clone(),
                m.line,
            );
        }
    }

    // 5. Survived mutants
    if let Some(mut_rep) = mutation {
        for s in mut_rep
            .results
            .iter()
            .filter(|r| r.status == "survived")
            .take(4)
        {
            push(
                "must-verify",
                "Untested Logic (Survived Mutant)",
                format!(
                    "If `{}` at `{}:{}` were changed to `{}`, your entire test suite still passes — is that behavior tested?",
                    s.mutant.original, s.mutant.file, s.mutant.line, s.mutant.mutated
                ),
                format!(
                    "Mutant ({}) survived `{}`.",
                    s.mutant.operator, mut_rep.test_command
                ),
                Some(s.mutant.file.clone()),
                Some(s.mutant.line),
            );
        }
    }

    // 6. Circular testing warnings
    for w in blast_radius.circular_test_warnings.iter().take(3) {
        let prio = if w.severity == Severity::High {
            "must-verify"
        } else {
            "should-verify"
        };
        push(
            prio,
            "Verification Integrity",
            format!(
                "Confirm tests in or covering `{}` validate real requirements rather than mirroring implementation assumptions.",
                w.file
            ),
            w.message.clone(),
            Some(w.file.clone()),
            None,
        );
    }

    // 7. Sensitive side effects
    let sensitive_effects = [
        (
            "auth",
            "Trace an unauthenticated and cross-tenant request through the modified auth paths — is fail-closed enforced?",
        ),
        (
            "money-billing",
            "Verify idempotency, rounding precision, and partial-failure rollback on the modified billing/ledger paths.",
        ),
        (
            "schema-migration",
            "Is the database migration backwards-compatible with currently running app replicas during zero-downtime deploy?",
        ),
        (
            "database",
            "Verify query tenant-scoping, indexing/query cost, and transaction boundaries on modified database paths.",
        ),
    ];

    for (key, prompt) in sensitive_effects {
        if let Some(files) = blast_radius.touched_side_effects.get(key) {
            if !files.is_empty() {
                let preview: Vec<String> = files.iter().take(4).cloned().collect();
                let extra = if files.len() > 4 {
                    format!(" (+{} more)", files.len() - 4)
                } else {
                    String::new()
                };
                push(
                    "should-verify",
                    &format!("Side Effect ({key})"),
                    prompt.to_string(),
                    format!("Touched in: {}{extra}", preview.join(", ")),
                    Some(files[0].clone()),
                    None,
                );
            }
        }
    }

    // 8. Broad blast radius
    if !blast_radius.impacted_entrypoints.is_empty() || blast_radius.direct_dependents.len() >= 3 {
        let evidence = if !blast_radius.impacted_entrypoints.is_empty() {
            let p: Vec<String> = blast_radius
                .impacted_entrypoints
                .iter()
                .take(5)
                .cloned()
                .collect();
            format!("Impacted entrypoints: {}", p.join(", "))
        } else {
            let p: Vec<String> = blast_radius
                .direct_dependents
                .iter()
                .take(5)
                .cloned()
                .collect();
            format!("Direct dependents: {}", p.join(", "))
        };
        push(
            "context",
            "Blast Radius",
            format!(
                "Review downstream impact across {} direct and {} transitive dependent file(s).",
                blast_radius.direct_dependents.len(),
                blast_radius.transitive_dependents.len()
            ),
            evidence,
            None,
            None,
        );
    }

    items
}

#[allow(clippy::too_many_arguments)]
pub fn compute_summary(
    guardrails: &[GuardrailViolation],
    assumptions: &[AssumptionFinding],
    api_breakages: &[ApiBreakage],
    suppressed_count: usize,
    blast_radius: &BlastRadiusReport,
    mutation: Option<&MutationReport>,
    spec_audit: Option<&SpecAuditReport>,
    comprehension_checklist: &[ComprehensionItem],
    fail_on: Severity,
    min_mutation_score: Option<u32>,
) -> AssaySummary {
    let mut score: i32 = 100;

    for g in guardrails {
        score -= g.severity.penalty();
    }
    for a in assumptions {
        score -= ((a.severity.penalty() as f64) * 0.6).ceil() as i32;
    }
    for b in api_breakages {
        score -= b.severity.penalty();
    }
    for w in &blast_radius.circular_test_warnings {
        score -= w.severity.penalty();
    }
    if let Some(sa) = spec_audit {
        for m in &sa.mismatches {
            score -= m.severity.penalty();
        }
    }
    if let Some(mut_rep) = mutation {
        if mut_rep.total_mutants > 0 && mut_rep.mutation_score < 100 {
            let gap = 100 - mut_rep.mutation_score;
            score -= ((gap as f64) * 0.25).round() as i32;
        }
    }

    score = score.clamp(0, 100);
    let grade = if score >= 90 {
        RiskGrade::A
    } else if score >= 78 {
        RiskGrade::B
    } else if score >= 62 {
        RiskGrade::C
    } else if score >= 45 {
        RiskGrade::D
    } else {
        RiskGrade::F
    };

    let blocking_guardrails = guardrails
        .iter()
        .filter(|g| g.severity.meets_threshold(fail_on))
        .count();
    let blocking_api = api_breakages
        .iter()
        .filter(|b| b.severity.meets_threshold(fail_on))
        .count();
    let blocking_spec = spec_audit
        .map(|sa| {
            sa.mismatches
                .iter()
                .filter(|m| m.severity.meets_threshold(fail_on))
                .count()
        })
        .unwrap_or(0);
    let mutation_blocks = match (mutation, min_mutation_score) {
        (Some(m), Some(min_sc)) if m.total_mutants > 0 && m.mutation_score < min_sc => 1,
        _ => 0,
    };

    let blocking_violations = blocking_guardrails + blocking_api + blocking_spec + mutation_blocks;

    let verdict = if blocking_violations > 0 {
        "BLOCK"
    } else if !guardrails.is_empty()
        || !assumptions.is_empty()
        || !api_breakages.is_empty()
        || !blast_radius.circular_test_warnings.is_empty()
    {
        "WARN"
    } else {
        "PASS"
    };

    AssaySummary {
        verdict: verdict.to_string(),
        grade,
        score,
        blocking_violations,
        total_violations: guardrails.len(),
        total_assumptions: assumptions.len(),
        total_api_breakages: api_breakages.len(),
        suppressed_count,
        blast_radius_files: blast_radius.changed_files.len()
            + blast_radius.direct_dependents.len()
            + blast_radius.transitive_dependents.len(),
        mutation_score: mutation
            .filter(|m| m.total_mutants > 0)
            .map(|m| m.mutation_score),
        comprehension_items_count: comprehension_checklist.len(),
    }
}
