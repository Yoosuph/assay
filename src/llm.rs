use crate::types::{
    AdversarialProbe, AssumptionCategory, AssumptionFinding, LlmConfig, Severity, SpecAuditReport,
    SpecMismatch,
};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawLlmAuditPayload {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    mismatches: Vec<RawMismatch>,
    #[serde(default)]
    assumptions: Vec<RawAssumption>,
    #[serde(default)]
    adversarial_tests: Vec<RawProbe>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMismatch {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    requirement: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAssumption {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    file: String,
    #[serde(default)]
    line: Option<usize>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    assumption: String,
    #[serde(default)]
    failure_mode: String,
    #[serde(default)]
    snippet: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProbe {
    #[serde(default)]
    file: String,
    #[serde(default)]
    symbol: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    suggested_test_code: String,
}

fn parse_severity(s: Option<&str>, fallback: Severity) -> Severity {
    match s.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" => Severity::Info,
        _ => fallback,
    }
}

fn parse_category(s: Option<&str>) -> AssumptionCategory {
    match s.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "nullability" => AssumptionCategory::Nullability,
        "error-handling" => AssumptionCategory::ErrorHandling,
        "time-currency-locale" => AssumptionCategory::TimeCurrencyLocale,
        "network-resilience" => AssumptionCategory::NetworkResilience,
        "concurrency-state" => AssumptionCategory::ConcurrencyState,
        "security-trust" => AssumptionCategory::SecurityTrust,
        _ => AssumptionCategory::MagicFallback,
    }
}

fn extract_json_object(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_prefix("```json") {
        if let Some(end) = stripped.rfind("```") {
            return stripped[..end].trim();
        }
    }
    if let Some(stripped) = trimmed.strip_prefix("```") {
        if let Some(end) = stripped.rfind("```") {
            return stripped[..end].trim();
        }
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if start < end {
            return &trimmed[start..=end];
        }
    }
    trimmed
}

fn build_audit_prompt(spec_text: &str, diff_text: &str) -> String {
    let truncated_diff: String = diff_text.chars().take(28_000).collect();
    format!(
        "You are Assay, a strict adversarial code verification auditor.\n\
Compare the SPECIFICATION against the CODE DIFF and return ONLY valid JSON matching:\n\
{{\n  \
  \"summary\": \"1-2 sentence audit summary\",\n  \
  \"mismatches\": [{{ \"kind\": \"missing-requirement|contradiction|undocumented-behavior\", \"severity\": \"critical|high|medium|low\", \"requirement\": \"...\", \"detail\": \"...\", \"file\": \"optional/path\", \"line\": 1 }}],\n  \
  \"assumptions\": [{{ \"category\": \"nullability|error-handling|time-currency-locale|network-resilience|concurrency-state|security-trust|magic-fallback\", \"severity\": \"high|medium|low\", \"file\": \"path\", \"line\": 1, \"title\": \"...\", \"assumption\": \"...\", \"failureMode\": \"...\", \"snippet\": \"...\" }}],\n  \
  \"adversarialTests\": [{{ \"file\": \"path\", \"symbol\": \"fnName\", \"category\": \"spec-edge-case\", \"description\": \"...\", \"suggestedTestCode\": \"...\" }}]\n\
}}\n\n\
=== SPECIFICATION ===\n{spec_text}\n\n\
=== CODE DIFF ===\n{truncated_diff}\n"
    )
}

fn resolve_provider(explicit: Option<&str>, cfg: Option<&LlmConfig>) -> String {
    if let Some(p) = explicit {
        let lower = p.trim().to_ascii_lowercase();
        if !lower.is_empty() && lower != "auto" {
            return lower;
        }
    }
    if let Some(c) = cfg {
        if let Some(ref p) = c.provider {
            let lower = p.trim().to_ascii_lowercase();
            if !lower.is_empty() && lower != "auto" {
                return lower;
            }
        }
    }
    if env::var("OPENAI_API_KEY").is_ok_and(|v| !v.is_empty()) {
        "openai".to_string()
    } else if env::var("ANTHROPIC_API_KEY").is_ok_and(|v| !v.is_empty()) {
        "anthropic".to_string()
    } else if env::var("GEMINI_API_KEY").is_ok_and(|v| !v.is_empty())
        || env::var("GOOGLE_API_KEY").is_ok_and(|v| !v.is_empty())
    {
        "gemini".to_string()
    } else {
        "mock".to_string()
    }
}

fn call_openai(model: &str, base_url: Option<&str>, prompt: &str) -> Result<String, String> {
    let key = env::var("OPENAI_API_KEY")
        .map_err(|_| "OPENAI_API_KEY environment variable is not set".to_string())?;
    let endpoint = format!(
        "{}/chat/completions",
        base_url
            .unwrap_or("https://api.openai.com/v1")
            .trim_end_matches('/')
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(45))
        .build();
    let resp: serde_json::Value = agent
        .post(&endpoint)
        .set("Authorization", &format!("Bearer {key}"))
        .set("Content-Type", "application/json")
        .send_json(serde_json::json!({
            "model": model,
            "temperature": 0.1,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": "Return strict JSON only." },
                { "role": "user", "content": prompt }
            ]
        }))
        .map_err(|e| format!("OpenAI request failed: {e}"))?
        .into_json()
        .map_err(|e| format!("OpenAI JSON decode failed: {e}"))?;

    resp.pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "OpenAI response missing choices[0].message.content".to_string())
}

fn call_anthropic(model: &str, base_url: Option<&str>, prompt: &str) -> Result<String, String> {
    let key = env::var("ANTHROPIC_API_KEY")
        .map_err(|_| "ANTHROPIC_API_KEY environment variable is not set".to_string())?;
    let endpoint = format!(
        "{}/v1/messages",
        base_url
            .unwrap_or("https://api.anthropic.com")
            .trim_end_matches('/')
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(45))
        .build();
    let resp: serde_json::Value = agent
        .post(&endpoint)
        .set("x-api-key", &key)
        .set("anthropic-version", "2023-06-01")
        .set("Content-Type", "application/json")
        .send_json(serde_json::json!({
            "model": model,
            "max_tokens": 2048,
            "temperature": 0.1,
            "messages": [
                { "role": "user", "content": prompt }
            ]
        }))
        .map_err(|e| format!("Anthropic request failed: {e}"))?
        .into_json()
        .map_err(|e| format!("Anthropic JSON decode failed: {e}"))?;

    resp.pointer("/content/0/text")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Anthropic response missing content[0].text".to_string())
}

fn call_gemini(model: &str, base_url: Option<&str>, prompt: &str) -> Result<String, String> {
    let key = env::var("GEMINI_API_KEY")
        .or_else(|_| env::var("GOOGLE_API_KEY"))
        .map_err(|_| "GEMINI_API_KEY or GOOGLE_API_KEY environment variable is not set".to_string())?;
    let root = base_url
        .unwrap_or("https://generativelanguage.googleapis.com/v1beta")
        .trim_end_matches('/');
    let endpoint = format!("{root}/models/{model}:generateContent?key={key}");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(45))
        .build();
    let resp: serde_json::Value = agent
        .post(&endpoint)
        .set("Content-Type", "application/json")
        .send_json(serde_json::json!({
            "contents": [{ "parts": [{ "text": prompt }] }],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json"
            }
        }))
        .map_err(|e| format!("Gemini request failed: {e}"))?
        .into_json()
        .map_err(|e| format!("Gemini JSON decode failed: {e}"))?;

    resp.pointer("/candidates/0/content/parts/0/text")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Gemini response missing candidates[0].content.parts[0].text".to_string())
}

fn call_ollama(model: &str, base_url: Option<&str>, prompt: &str) -> Result<String, String> {
    let endpoint = format!(
        "{}/api/chat",
        base_url
            .unwrap_or("http://127.0.0.1:11434")
            .trim_end_matches('/')
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .build();
    let resp: serde_json::Value = agent
        .post(&endpoint)
        .set("Content-Type", "application/json")
        .send_json(serde_json::json!({
            "model": model,
            "stream": false,
            "format": "json",
            "messages": [
                { "role": "user", "content": prompt }
            ]
        }))
        .map_err(|e| format!("Ollama request failed: {e}"))?
        .into_json()
        .map_err(|e| format!("Ollama JSON decode failed: {e}"))?;

    resp.pointer("/message/content")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Ollama response missing message.content".to_string())
}

/// Deterministic offline heuristic spec-vs-diff evaluator for `--llm mock` and zero-API-key runs.
fn run_mock_spec_audit(spec_text: &str, diff_text: &str, spec_path: Option<String>) -> SpecAuditReport {
    let mut mismatches = Vec::new();
    let lower_diff = diff_text.to_ascii_lowercase();

    // Extract bullet (`- `, `* `) and numbered (`1. `, `1) `) requirements from markdown spec
    for raw_line in spec_text.lines() {
        let trimmed = raw_line.trim();
        let req = if let Some(b) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            b.trim()
        } else {
            let digits_end = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits_end > 0 {
                let after = &trimmed[digits_end..];
                after
                    .strip_prefix(". ")
                    .or_else(|| after.strip_prefix(") "))
                    .map(str::trim)
                    .unwrap_or("")
            } else {
                ""
            }
        };
        if req.len() < 12 {
            continue;
        }
        let lower_req = req.to_ascii_lowercase();

        if (lower_req.contains("integer") || lower_req.contains("cents"))
            && (diff_text.contains("0.029") || diff_text.contains("0.3") || lower_diff.contains("parsefloat"))
        {
            mismatches.push(SpecMismatch {
                kind: "contradiction".to_string(),
                severity: Severity::Critical,
                requirement: req.to_string(),
                detail: "Code computes monetary values using IEEE-754 floating-point arithmetic instead of integer minor units (cents).".to_string(),
                file: None,
                line: None,
            });
        } else if (lower_req.contains("explicit") && lower_req.contains("currency"))
            && (diff_text.contains("|| \"USD\"") || diff_text.contains("|| 'USD'") || diff_text.contains("?? \"USD\""))
        {
            mismatches.push(SpecMismatch {
                kind: "contradiction".to_string(),
                severity: Severity::High,
                requirement: req.to_string(),
                detail: "Code silently falls back to default currency `\"USD\"` instead of rejecting missing/unsupported currency codes.".to_string(),
                file: None,
                line: None,
            });
        } else if lower_req.contains("idempoten") && !lower_diff.contains("idempoten") {
            mismatches.push(SpecMismatch {
                kind: "missing-requirement".to_string(),
                severity: Severity::High,
                requirement: req.to_string(),
                detail: "No idempotency key validation or deduplication found in the diff.".to_string(),
                file: None,
                line: None,
            });
        } else if (lower_req.contains("timeout") || lower_req.contains("retry"))
            && lower_diff.contains("fetch(")
            && !lower_diff.contains("timeout")
            && !lower_diff.contains("abortsignal")
        {
            mismatches.push(SpecMismatch {
                kind: "missing-requirement".to_string(),
                severity: Severity::Medium,
                requirement: req.to_string(),
                detail: "Outbound `fetch()` call has no timeout or retry/dead-letter handling.".to_string(),
                file: None,
                line: None,
            });
        } else if (lower_req.contains("authenticate") || lower_req.contains("requireauth"))
            && (lower_diff.contains("router.post") || lower_diff.contains("app.post"))
            && !lower_diff.contains("requireauth")
            && !lower_diff.contains("authenticate")
        {
            mismatches.push(SpecMismatch {
                kind: "missing-requirement".to_string(),
                severity: Severity::Critical,
                requirement: req.to_string(),
                detail: "Mutating route handler in diff does not invoke authentication middleware.".to_string(),
                file: None,
                line: None,
            });
        }
    }

    let summary = if mismatches.is_empty() {
        "Offline heuristic spec audit found no obvious contradictions between specification bullets and diff.".to_string()
    } else {
        format!(
            "Offline heuristic spec audit flagged {} specification mismatch(es) against the diff.",
            mismatches.len()
        )
    };

    SpecAuditReport {
        provider: "mock".to_string(),
        model: "assay-heuristic-spec-v1".to_string(),
        spec_path,
        summary,
        mismatches,
        assumptions: Vec::new(),
        adversarial_tests: Vec::new(),
        error: None,
    }
}

pub fn run_spec_audit(
    repo_root: &Path,
    spec_path_opt: Option<&str>,
    diff_text: &str,
    explicit_provider: Option<&str>,
    explicit_model: Option<&str>,
    llm_cfg: Option<&LlmConfig>,
) -> Option<SpecAuditReport> {
    if explicit_provider.is_some_and(|p| p.eq_ignore_ascii_case("none")) {
        return None;
    }

    let spec_rel_or_abs = spec_path_opt?;
    let resolved_spec = {
        let p = Path::new(spec_rel_or_abs);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        }
    };

    let spec_label = Some(spec_rel_or_abs.to_string());
    let spec_text = match fs::read_to_string(&resolved_spec) {
        Ok(s) => s,
        Err(e) => {
            return Some(SpecAuditReport {
                provider: "none".to_string(),
                model: "none".to_string(),
                spec_path: spec_label,
                summary: "Failed reading specification file.".to_string(),
                mismatches: Vec::new(),
                assumptions: Vec::new(),
                adversarial_tests: Vec::new(),
                error: Some(format!(
                    "Could not read spec file {}: {e}",
                    resolved_spec.display()
                )),
            });
        }
    };

    let provider = resolve_provider(explicit_provider, llm_cfg);
    if provider == "none" {
        return None;
    }
    if provider == "mock" {
        return Some(run_mock_spec_audit(&spec_text, diff_text, spec_label));
    }

    let default_model = match provider.as_str() {
        "openai" => "gpt-4o-mini",
        "anthropic" => "claude-3-5-sonnet-latest",
        "gemini" => "gemini-2.5-flash",
        "ollama" => "qwen2.5-coder:7b",
        _ => "default",
    };
    let model = explicit_model
        .map(str::to_string)
        .or_else(|| llm_cfg.and_then(|c| c.model.clone()))
        .unwrap_or_else(|| default_model.to_string());
    let base_url = llm_cfg.and_then(|c| c.base_url.as_deref());

    let prompt = build_audit_prompt(&spec_text, diff_text);
    let raw_res = match provider.as_str() {
        "openai" => call_openai(&model, base_url, &prompt),
        "anthropic" => call_anthropic(&model, base_url, &prompt),
        "gemini" => call_gemini(&model, base_url, &prompt),
        "ollama" => call_ollama(&model, base_url, &prompt),
        other => Err(format!(
            "Unsupported LLM provider `{other}` (expected openai, anthropic, gemini, ollama, mock, or none)"
        )),
    };

    match raw_res {
        Ok(raw_body) => {
            let json_slice = extract_json_object(&raw_body);
            match serde_json::from_str::<RawLlmAuditPayload>(json_slice) {
                Ok(parsed) => {
                    let mismatches = parsed
                        .mismatches
                        .into_iter()
                        .map(|m| SpecMismatch {
                            kind: if m.kind.is_empty() {
                                "missing-requirement".to_string()
                            } else {
                                m.kind
                            },
                            severity: parse_severity(m.severity.as_deref(), Severity::High),
                            requirement: m.requirement,
                            detail: m.detail,
                            file: m.file,
                            line: m.line,
                        })
                        .collect();

                    let assumptions = parsed
                        .assumptions
                        .into_iter()
                        .enumerate()
                        .map(|(i, a)| AssumptionFinding {
                            id: format!("ASM-LLM-{:02}", i + 1),
                            category: parse_category(a.category.as_deref()),
                            severity: parse_severity(a.severity.as_deref(), Severity::Medium),
                            file: a.file,
                            line: a.line.unwrap_or(1),
                            title: a.title,
                            assumption: a.assumption,
                            failure_mode: a.failure_mode,
                            snippet: a.snippet,
                            source: "llm".to_string(),
                        })
                        .collect();

                    let adversarial_tests = parsed
                        .adversarial_tests
                        .into_iter()
                        .map(|p| AdversarialProbe {
                            file: p.file,
                            symbol: p.symbol,
                            category: if p.category.is_empty() {
                                "spec-edge-case".to_string()
                            } else {
                                p.category
                            },
                            description: p.description,
                            suggested_test_code: p.suggested_test_code,
                            source: "llm".to_string(),
                        })
                        .collect();

                    Some(SpecAuditReport {
                        provider,
                        model,
                        spec_path: spec_label,
                        summary: if parsed.summary.is_empty() {
                            "LLM specification audit complete.".to_string()
                        } else {
                            parsed.summary
                        },
                        mismatches,
                        assumptions,
                        adversarial_tests,
                        error: None,
                    })
                }
                Err(e) => Some(SpecAuditReport {
                    provider,
                    model,
                    spec_path: spec_label,
                    summary: "LLM returned non-JSON spec audit output.".to_string(),
                    mismatches: Vec::new(),
                    assumptions: Vec::new(),
                    adversarial_tests: Vec::new(),
                    error: Some(format!("Failed parsing LLM JSON response: {e}")),
                }),
            }
        }
        Err(err) => Some(SpecAuditReport {
            provider,
            model,
            spec_path: spec_label,
            summary: "LLM spec audit request failed.".to_string(),
            mismatches: Vec::new(),
            assumptions: Vec::new(),
            adversarial_tests: Vec::new(),
            error: Some(err),
        }),
    }
}
