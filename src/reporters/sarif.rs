use crate::types::{AssayReport, Severity};
use std::collections::BTreeMap;

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

pub fn render_sarif_report(report: &AssayReport) -> String {
    let mut rules_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut results: Vec<serde_json::Value> = Vec::new();

    for g in &report.guardrails {
        rules_map.entry(g.rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": g.rule_id,
                "name": g.rule_name,
                "shortDescription": { "text": g.rule_name },
                "help": { "text": g.remediation.clone().unwrap_or_else(|| g.message.clone()) },
                "defaultConfiguration": { "level": sarif_level(g.severity) }
            })
        });

        results.push(serde_json::json!({
            "ruleId": g.rule_id,
            "level": sarif_level(g.severity),
            "message": { "text": g.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": g.file },
                    "region": {
                        "startLine": g.line.max(1),
                        "startColumn": g.column.unwrap_or(1).max(1)
                    }
                }
            }]
        }));
    }

    for b in &report.api_breakages {
        let rule_id = format!("assay/api-breakage/{}", b.kind);
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": rule_id,
                "name": format!("Breaking API change ({})", b.kind),
                "shortDescription": { "text": format!("Breaking API contract change: {}", b.kind) },
                "defaultConfiguration": { "level": sarif_level(b.severity) }
            })
        });

        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": sarif_level(b.severity),
            "message": { "text": format!("{} (before: `{}`, after: `{}`)", b.message, b.before, b.after) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": b.file },
                    "region": { "startLine": b.line.max(1) }
                }
            }]
        }));
    }

    for a in &report.assumptions {
        let rule_id = format!("assay/assumption/{}", a.category.as_str());
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": rule_id,
                "name": a.title,
                "shortDescription": { "text": a.title },
                "defaultConfiguration": { "level": sarif_level(a.severity) }
            })
        });

        results.push(serde_json::json!({
            "ruleId": rule_id,
            "level": sarif_level(a.severity),
            "message": { "text": format!("{} — Breaks when: {}", a.assumption, a.failure_mode) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": a.file },
                    "region": { "startLine": a.line.max(1) }
                }
            }]
        }));
    }

    if let Some(ref mut_rep) = report.mutation {
        for r in mut_rep.results.iter().filter(|r| r.status == "survived") {
            let rule_id = format!("assay/survived-mutant/{}", r.mutant.operator);
            rules_map.entry(rule_id.clone()).or_insert_with(|| {
                serde_json::json!({
                    "id": rule_id,
                    "name": format!("Survived mutant ({})", r.mutant.operator),
                    "shortDescription": { "text": "Adversarial code mutation survived the test suite" },
                    "defaultConfiguration": { "level": "warning" }
                })
            });

            results.push(serde_json::json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": {
                    "text": format!(
                        "Mutant {} survived tests: {} (`{}` -> `{}`)",
                        r.mutant.id, r.mutant.description, r.mutant.original, r.mutant.mutated
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": r.mutant.file },
                        "region": { "startLine": r.mutant.line.max(1) }
                    }
                }]
            }));
        }
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Assay",
                    "version": report.version,
                    "informationUri": "https://github.com/Yoosuph/assay",
                    "rules": rules_map.into_values().collect::<Vec<_>>()
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}
