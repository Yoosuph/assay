use crate::types::{AssayReport, Severity};

struct Palette {
    reset: &'static str,
    bold: &'static str,
    dim: &'static str,
    red: &'static str,
    yellow: &'static str,
    green: &'static str,
    cyan: &'static str,
    magenta: &'static str,
}

impl Palette {
    fn new(color: bool) -> Self {
        if color {
            Self {
                reset: "\x1b[0m",
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                red: "\x1b[31m",
                yellow: "\x1b[33m",
                green: "\x1b[32m",
                cyan: "\x1b[36m",
                magenta: "\x1b[35m",
            }
        } else {
            Self {
                reset: "",
                bold: "",
                dim: "",
                red: "",
                yellow: "",
                green: "",
                cyan: "",
                magenta: "",
            }
        }
    }

    fn sev_color(&self, sev: Severity) -> &'static str {
        match sev {
            Severity::Critical | Severity::High => self.red,
            Severity::Medium => self.yellow,
            Severity::Low | Severity::Info => self.cyan,
        }
    }
}

pub fn render_terminal_report(report: &AssayReport, use_color: bool) -> String {
    let p = Palette::new(use_color);
    let mut out = String::with_capacity(4096);

    let verdict_color = match report.summary.verdict.as_str() {
        "PASS" => p.green,
        "WARN" => p.yellow,
        _ => p.red,
    };

    out.push_str(&format!(
        "\n{}{}ASSAY v{}{}  {}Verification & Comprehension Engine{}\n",
        p.bold, p.cyan, report.version, p.reset, p.dim, p.reset
    ));
    out.push_str(&format!(
        "{}──────────────────────────────────────────────────────────────────────{}\n",
        p.dim, p.reset
    ));
    out.push_str(&format!(
        "Verdict: {}{}{}{}   Grade: {}{}{} ({}/100)   Target: {}{}{}\n",
        p.bold,
        verdict_color,
        report.summary.verdict,
        p.reset,
        p.bold,
        report.summary.grade.as_str(),
        p.reset,
        report.summary.score,
        p.cyan,
        report.target,
        p.reset
    ));
    out.push_str(&format!(
        "Guardrails: {} ({} blocking) | Assumptions: {} | API Breakages: {} | Blast Radius: {} file(s)",
        report.summary.total_violations,
        report.summary.blocking_violations,
        report.summary.total_assumptions,
        report.summary.total_api_breakages,
        report.summary.blast_radius_files
    ));
    if report.summary.suppressed_count > 0 {
        out.push_str(&format!(" | Suppressed: {}", report.summary.suppressed_count));
    }
    if let Some(ms) = report.summary.mutation_score {
        out.push_str(&format!(" | Mutation Score: {ms}%"));
    }
    out.push_str("\n\n");

    // 1. Blast Radius
    let br = &report.blast_radius;
    out.push_str(&format!(
        "{}1. BLAST RADIUS & SIDE EFFECTS{}\n",
        p.bold, p.reset
    ));
    out.push_str(&format!(
        "   Changed: {} file(s) (+{} / -{}) | Direct dependents: {} | Transitive: {} | Impacted entrypoints: {}\n",
        br.changed_files.len(),
        br.total_additions,
        br.total_deletions,
        br.direct_dependents.len(),
        br.transitive_dependents.len(),
        br.impacted_entrypoints.len()
    ));

    let active_se: Vec<(&String, &Vec<String>)> = br
        .touched_side_effects
        .iter()
        .filter(|(_, files)| !files.is_empty())
        .collect();
    if !active_se.is_empty() {
        let tags: Vec<String> = active_se
            .iter()
            .map(|(cat, files)| format!("{} ({})", cat, files.len()))
            .collect();
        out.push_str(&format!(
            "   Side effects touched: {}{}{}\n",
            p.magenta,
            tags.join(", "),
            p.reset
        ));
    }
    for warn in &br.circular_test_warnings {
        out.push_str(&format!(
            "   {}[{}]{} {}: {}\n",
            p.sev_color(warn.severity),
            warn.severity.as_str().to_ascii_uppercase(),
            p.reset,
            warn.file,
            warn.message
        ));
    }
    out.push('\n');

    // 2. Guardrail Violations
    out.push_str(&format!(
        "{}2. ARCHITECTURAL & DOMAIN GUARDRAILS ({}){}\n",
        p.bold,
        report.guardrails.len(),
        p.reset
    ));
    if report.guardrails.is_empty() {
        out.push_str(&format!(
            "   {}✓ All active guardrail rules passed.{}\n",
            p.green, p.reset
        ));
    } else {
        for v in &report.guardrails {
            out.push_str(&format!(
                "   {}{}[{}]{} {}:{}  {}({}){}\n",
                p.bold,
                p.sev_color(v.severity),
                v.severity.as_str().to_ascii_uppercase(),
                p.reset,
                v.file,
                v.line,
                p.dim,
                v.rule_id,
                p.reset
            ));
            out.push_str(&format!("      {}\n", v.message));
            if let Some(ref snip) = v.snippet {
                if !snip.is_empty() {
                    out.push_str(&format!("      {}> {}{}\n", p.dim, snip, p.reset));
                }
            }
            if let Some(ref rem) = v.remediation {
                if !rem.is_empty() {
                    out.push_str(&format!("      {}Fix:{} {}\n", p.cyan, p.reset, rem));
                }
            }
        }
    }
    out.push('\n');

    // 3. API Contract Breakages
    if !report.api_breakages.is_empty() {
        out.push_str(&format!(
            "{}3. BREAKING API CONTRACT CHANGES ({}){}\n",
            p.bold,
            report.api_breakages.len(),
            p.reset
        ));
        for b in &report.api_breakages {
            out.push_str(&format!(
                "   {}{}[{}]{} {}:{} `{}` ({})\n",
                p.bold,
                p.sev_color(b.severity),
                b.severity.as_str().to_ascii_uppercase(),
                p.reset,
                b.file,
                b.line,
                b.symbol,
                b.kind
            ));
            out.push_str(&format!("      {}\n", b.message));
            out.push_str(&format!(
                "      {}Before:{} {}  ->  {}After:{} {}\n",
                p.dim, p.reset, b.before, p.dim, p.reset, b.after
            ));
        }
        out.push('\n');
    }

    // 4. Implicit Assumptions
    out.push_str(&format!(
        "{}4. IMPLICIT AI ASSUMPTIONS & EDGE-CASE RISKS ({}){}\n",
        p.bold,
        report.assumptions.len(),
        p.reset
    ));
    if report.assumptions.is_empty() {
        out.push_str(&format!(
            "   {}✓ No high-risk unverified assumptions detected.{}\n",
            p.green, p.reset
        ));
    } else {
        for a in report.assumptions.iter().take(15) {
            out.push_str(&format!(
                "   {}[{}]{} {}:{} — {}{}{}\n",
                p.sev_color(a.severity),
                a.severity.as_str().to_ascii_uppercase(),
                p.reset,
                a.file,
                a.line,
                p.bold,
                a.title,
                p.reset
            ));
            out.push_str(&format!("      Assumes: {}\n", a.assumption));
            out.push_str(&format!(
                "      {}Breaks when:{} {}\n",
                p.yellow, p.reset, a.failure_mode
            ));
        }
        if report.assumptions.len() > 15 {
            out.push_str(&format!(
                "   {}... and {} more assumption finding(s).{}\n",
                p.dim,
                report.assumptions.len() - 15,
                p.reset
            ));
        }
    }
    out.push('\n');

    // 5. Mutation Red-Team
    if let Some(ref mut_rep) = report.mutation {
        out.push_str(&format!(
            "{}5. ADVERSARIAL MUTATION RED-TEAM{}\n",
            p.bold, p.reset
        ));
        if let Some(ref reason) = mut_rep.skipped_reason {
            out.push_str(&format!("   {}Skipped:{} {}\n", p.yellow, p.reset, reason));
        } else {
            let sc_color = if mut_rep.mutation_score >= 80 {
                p.green
            } else if mut_rep.mutation_score >= 60 {
                p.yellow
            } else {
                p.red
            };
            out.push_str(&format!(
                "   Score: {}{}%{} ({} killed, {} survived, {} timeout) via `{}`",
                 p.bold.to_string() + sc_color,
                mut_rep.mutation_score,
                p.reset,
                mut_rep.killed,
                mut_rep.survived,
                mut_rep.timed_out,
                mut_rep.test_command
            ));
            if let Some(ms) = mut_rep.duration_ms {
                out.push_str(&format!(" in {ms}ms"));
            }
            out.push('\n');

            for r in mut_rep.results.iter().filter(|r| r.status == "survived") {
                out.push_str(&format!(
                    "   {}[SURVIVED]{} {} {}:{} — {} (`{}` -> `{}`)\n",
                    p.red,
                    p.reset,
                    r.mutant.id,
                    r.mutant.file,
                    r.mutant.line,
                    r.mutant.description,
                    r.mutant.original,
                    r.mutant.mutated
                ));
            }
        }
        if !mut_rep.probes.is_empty() {
            out.push_str(&format!(
                "   Adversarial test probes generated: {}\n",
                mut_rep.probes.len()
            ));
        }
        out.push('\n');
    }

    // 6. Spec Audit
    if let Some(ref sa) = report.spec_audit {
        out.push_str(&format!(
            "{}6. SPECIFICATION ALIGNMENT ({}/{}){}\n",
            p.bold, sa.provider, sa.model, p.reset
        ));
        out.push_str(&format!("   {}\n", sa.summary));
        if let Some(ref err) = sa.error {
            out.push_str(&format!("   {}Error:{} {}\n", p.yellow, p.reset, err));
        }
        for m in &sa.mismatches {
            out.push_str(&format!(
                "   {}[{}]{} {}: {} — {}\n",
                p.sev_color(m.severity),
                m.severity.as_str().to_ascii_uppercase(),
                p.reset,
                m.kind,
                m.requirement,
                m.detail
            ));
        }
        out.push('\n');
    }

    // 7. Comprehension Gate Checklist
    out.push_str(&format!(
        "{}COMPREHENSION GATE CHECKLIST ({} item(s)){}\n",
        p.bold,
        report.comprehension_checklist.len(),
        p.reset
    ));
    if report.comprehension_checklist.is_empty() {
        out.push_str(&format!(
            "   {}✓ No elevated human sign-off questions triggered.{}\n",
            p.green, p.reset
        ));
    } else {
        for item in &report.comprehension_checklist {
            let badge = match item.priority.as_str() {
                "must-verify" => format!("{}[MUST]{}", p.red, p.reset),
                "should-verify" => format!("{}[SHOULD]{}", p.yellow, p.reset),
                _ => format!("{}[INFO]{}", p.cyan, p.reset),
            };
            out.push_str(&format!(
                "   [ ] {} {} ({}): {}\n       {}{}{}\n",
                badge, item.id, item.category, item.question, p.dim, item.evidence, p.reset
            ));
        }
    }

    out
}
