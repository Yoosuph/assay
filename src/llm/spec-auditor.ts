import fs from "node:fs";
import path from "node:path";
import type {
  AdversarialProbe,
  AssumptionFinding,
  LLMProvider,
  SpecAuditReport,
  SpecMismatch,
} from "../types.js";

const SYSTEM_PROMPT = `You are Assay, an adversarial, implementation-independent code verification auditor.
Your job is NOT to praise code or give style nitpicks. Your job is to expose:
1. Spec-vs-diff mismatches: requirements in the spec missing from the diff, unrequested silent behavior, or contradictions.
2. Hidden behavioral assumptions: unstated preconditions about nullability, currency/timezones, retries, idempotency, concurrency, tenant isolation, or error handling.
3. Concrete adversarial test cases that could break this diff.

Respond ONLY with strict valid JSON matching this schema:
{
  "summary": "string (2-3 sentences max)",
  "mismatches": [
    {
      "kind": "missing-requirement" | "unrequested-behavior" | "contradiction",
      "severity": "critical" | "high" | "medium" | "low",
      "requirement": "short requirement title",
      "detail": "concrete explanation referencing code behavior",
      "file": "optional relative file path",
      "line": 1
    }
  ],
  "assumptions": [
    {
      "category": "nullability" | "error-handling" | "time-currency-locale" | "network-resilience" | "concurrency-state" | "security-trust" | "magic-fallback",
      "severity": "critical" | "high" | "medium" | "low",
      "file": "relative file path",
      "line": 1,
      "title": "short title",
      "assumption": "what the code silently assumes",
      "failureMode": "concrete way this fails in production",
      "snippet": "relevant code snippet"
    }
  ],
  "adversarialTests": [
    {
      "file": "relative file path",
      "symbol": "function or route name",
      "category": "edge-case category",
      "description": "what bug this test catches",
      "suggestedTestCode": "concise runnable test snippet"
    }
  ]
}`;

function extractJsonObject(raw: string): Record<string, unknown> {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/);
  const candidate = fenced ? fenced[1]!.trim() : trimmed;
  const firstBrace = candidate.indexOf("{");
  const lastBrace = candidate.lastIndexOf("}");
  if (firstBrace === -1 || lastBrace === -1 || lastBrace <= firstBrace) {
    throw new Error("LLM response did not contain a valid JSON object.");
  }
  return JSON.parse(candidate.slice(firstBrace, lastBrace + 1)) as Record<string, unknown>;
}

export async function runSpecAudit(opts: {
  provider: LLMProvider;
  repoRoot: string;
  diffText: string;
  specPath?: string;
}): Promise<SpecAuditReport> {
  let specText = "";
  let resolvedSpecPath: string | undefined;

  if (opts.specPath) {
    resolvedSpecPath = path.isAbsolute(opts.specPath)
      ? opts.specPath
      : path.join(opts.repoRoot, opts.specPath);
    if (!fs.existsSync(resolvedSpecPath)) {
      return {
        provider: opts.provider.name,
        model: opts.provider.model,
        specPath: opts.specPath,
        summary: "Spec audit skipped because spec file was not found.",
        mismatches: [],
        assumptions: [],
        adversarialTests: [],
        error: `Spec file not found: ${resolvedSpecPath}`,
      };
    }
    specText = fs.readFileSync(resolvedSpecPath, "utf8");
  }

  // Cap payload sizes to stay well inside context windows
  const boundedDiff = opts.diffText.slice(0, 32000);
  const boundedSpec = specText.slice(0, 12000);

  const userParts: string[] = [];
  if (boundedSpec) {
    userParts.push("## SPECIFICATION\n" + boundedSpec);
  }
  userParts.push("## GIT DIFF\n" + (boundedDiff || "(empty diff)"));

  try {
    const raw = await opts.provider.complete(
      [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: userParts.join("\n\n") },
      ],
      { jsonMode: true, temperature: 0.1 }
    );

    const parsed = extractJsonObject(raw);
    const mismatches = Array.isArray(parsed.mismatches)
      ? (parsed.mismatches as SpecMismatch[])
      : [];

    const assumptions: AssumptionFinding[] = Array.isArray(parsed.assumptions)
      ? (parsed.assumptions as Array<Omit<AssumptionFinding, "id" | "source">>).map((a, idx) => ({
          id: `LLM-ASM-${String(idx + 1).padStart(3, "0")}`,
          source: "llm",
          category: a.category ?? "magic-fallback",
          severity: a.severity ?? "medium",
          file: a.file ?? "diff",
          line: typeof a.line === "number" ? a.line : 1,
          title: a.title ?? "Semantic assumption",
          assumption: a.assumption ?? "",
          failureMode: a.failureMode ?? "",
          snippet: a.snippet ?? "",
        }))
      : [];

    const adversarialTests: AdversarialProbe[] = Array.isArray(parsed.adversarialTests)
      ? (parsed.adversarialTests as Array<Omit<AdversarialProbe, "source">>).map((t) => ({
          file: t.file ?? "diff",
          symbol: t.symbol ?? "unknown",
          category: t.category ?? "adversarial",
          description: t.description ?? "",
          suggestedTestCode: t.suggestedTestCode ?? "",
          source: "llm",
        }))
      : [];

    return {
      provider: opts.provider.name,
      model: opts.provider.model,
      specPath: opts.specPath,
      summary: typeof parsed.summary === "string" ? parsed.summary : "Semantic audit completed.",
      mismatches,
      assumptions,
      adversarialTests,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      provider: opts.provider.name,
      model: opts.provider.model,
      specPath: opts.specPath,
      summary: "LLM spec audit encountered an error; deterministic checks still ran.",
      mismatches: [],
      assumptions: [],
      adversarialTests: [],
      error: msg,
    };
  }
}
