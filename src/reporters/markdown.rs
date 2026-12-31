use crate::types::AssayReport;

pub fn render_markdown_report(report: &AssayReport) -> String {
    let mut md = String::with_capacity(4096);
    let badge = match report.summary.verdict.as_str() {
        "PASS" => "PASS",
        "WARN" => "WARN",
        _ => "BLOCK",
    };

    md.push_str(&format!(
        "# Assay Verification & Comprehension Report — `{badge}` (Grade {}, {}/100)\n\n",
        report.summary.grade.as_str(),
        report.summary.score
    ));
    md.push_str(&format!(
        "- **Target:** `{}`\n- **Guardrails:** {} ({} blocking)\n- **Implicit Assumptions:** {}\n- **API Breakages:** {}\n- **Blast Radius:** {} file(s) ({} entrypoint(s))",
        report.target,
        report.summary.total_violations,
        report.summary.blocking_violations,
        report.summary.total_assumptions,
        report.summary.total_api_breakages,
        report.summary.blast_radius_files,
        report.blast_radius.impacted_entrypoints.len()
    ));
    if report.summary.suppressed_count > 0 {
        md.push_str(&format!(
            "\n- **Audited Suppressions (`assay-ignore`):** {}",
            report.summary.suppressed_count
        ));
    }
    if let Some(ms) = report.summary.mutation_score {
        md.push_str(&format!("\n- **Mutation Score:** {ms}%"));
    }
    md.push_str("\n\n");

    // Comprehension Gate Checklist first for PR reviewers!
    md.push_str("## Comprehension Gate Checklist\n\n");
    if report.comprehension_checklist.is_empty() {
        md.push_str("_No elevated human verification questions triggered for this change._\n\n");
    } else {
        for item in &report.comprehension_checklist {
            let tag = match item.priority.as_str() {
                "must-verify" => "**[MUST]**",
                "should-verify" => "**[SHOULD]**",
                _ => "[CONTEXT]",
            };
            md.push_str(&format!(
                "- [ ] {} `{}` ({}): {}\n  - _{}_\n",
                tag, item.id, item.category, item.question, item.evidence
            ));
        }
        md.push('\n');
    }

    // Blast Radius
    let br = &report.blast_radius;
    md.push_str("## Blast Radius & Side Effects\n\n");
    md.push_str(&format!(
        "- **Changed files ({}):** +{}/-{}\n- **Direct dependents:** {}\n- **Transitive dependents:** {}\n- **Impacted entrypoints:** {}\n",
        br.changed_files.len(),
        br.total_additions,
        br.total_deletions,
        br.direct_dependents.len(),
        br.transitive_dependents.len(),
        if br.impacted_entrypoints.is_empty() {
            "none".to_string()
        } else {
            br.impacted_entrypoints
                .iter()
                .map(|f| format!("`{f}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));

    let active_se: Vec<String> = br
        .touched_side_effects
        .iter()
        .filter(|(_, files)| !files.is_empty())
        .map(|(cat, files)| format!("`{cat}` ({})", files.len()))
        .collect();
    if !active_se.is_empty() {
        md.push_str(&format!("- **Side effects touched:** {}\n", active_se.join(", ")));
    }
    for w in &br.circular_test_warnings {
        md.push_str(&format!(
            "- **Test Integrity Warning (`{}`):** `{}` — {}\n",
            w.severity.as_str().to_ascii_uppercase(),
            w.file,
            w.message
        ));
    }
    md.push('\n');

    // Guardrail violations
    if !report.guardrails.is_empty() {
        md.push_str("## Architectural & Domain Guardrail Violations\n\n");
        md.push_str("| Severity | Rule | Location | Message |\n|---|---|---|---|\n");
        for v in &report.guardrails {
            md.push_str(&format!(
                "| `{}` | `{}` | `{}:{}` | {} |\n",
                v.severity.as_str().to_ascii_uppercase(),
                v.rule_id,
                v.file,
                v.line,
                v.message.replace('|', "\\|")
            ));
        }
        md.push('\n');
    }

    // API Breakages
    if !report.api_breakages.is_empty() {
        md.push_str("## Breaking API Contract Changes\n\n");
        for b in &report.api_breakages {
            md.push_str(&format!(
                "- **`[{}]` `{}`** at `{}:{}` (`{}`): {}\n  - Before: `{}`\n  - After: `{}`\n",
                b.severity.as_str().to_ascii_uppercase(),
                b.symbol,
                b.file,
                b.line,
                b.kind,
                b.message,
                b.before,
                b.after
            ));
        }
        md.push('\n');
    }

    // Assumptions
    if !report.assumptions.is_empty() {
        md.push_str("## Implicit AI Assumptions\n\n");
        for a in &report.assumptions {
            md.push_str(&format!(
                "- **`[{}]` {}** (`{}:{}`)\n  - **Assumes:** {}\n  - **Failure mode:** {}\n",
                a.severity.as_str().to_ascii_uppercase(),
                a.title,
                a.file,
                a.line,
                a.assumption,
                a.failure_mode
            ));
        }
        md.push('\n');
    }

    // Mutation Red-Team
    if let Some(ref mut_rep) = report.mutation {
        md.push_str("## Adversarial Mutation Red-Team\n\n");
        if let Some(ref reason) = mut_rep.skipped_reason {
            md.push_str(&format!("_Skipped: {reason}_\n\n"));
        } else {
            md.push_str(&format!(
                "**Mutation Score:** `{}%` ({} killed, {} survived, {} timed out) using `{}`\n\n",
                mut_rep.mutation_score,
                mut_rep.killed,
                mut_rep.survived,
                mut_rep.timed_out,
                mut_rep.test_command
            ));
            let survived: Vec<_> = mut_rep
                .results
                .iter()
                .filter(|r| r.status == "survived")
                .collect();
            if !survived.is_empty() {
                md.push_str("### Surviving Mutants (Test Suite Blind Spots)\n\n");
                for r in survived {
                    md.push_str(&format!(
                        "- **`{}`** `{}:{}` — {} (`{}` -> `{}`)\n",
                        r.mutant.id,
                        r.mutant.file,
                        r.mutant.line,
                        r.mutant.description,
                        r.mutant.original,
                        r.mutant.mutated
                    ));
                }
                md.push('\n');
            }
        }
    }

    // Spec Audit
    if let Some(ref sa) = report.spec_audit {
        md.push_str(&format!(
            "## Specification Audit (`{}` / `{}`)\n\n{}\n\n",
            sa.provider, sa.model, sa.summary
        ));
        for m in &sa.mismatches {
            md.push_str(&format!(
                "- **`[{}]` {}** — **{}**: {}\n",
                m.severity.as_str().to_ascii_uppercase(),
                m.kind,
                m.requirement,
                m.detail
            ));
        }
        if !sa.mismatches.is_empty() {
            md.push('\n');
        }
    }

    md
}
