import type { LLMMessage, LLMProvider } from "../types.js";

export type ProviderName = "openai" | "anthropic" | "gemini" | "ollama" | "mock" | "none";

export interface CreateProviderOptions {
  provider?: ProviderName;
  model?: string;
  baseUrl?: string;
}

class OpenAIProvider implements LLMProvider {
  readonly name = "openai";
  readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;

  constructor(apiKey: string, model?: string, baseUrl?: string) {
    this.apiKey = apiKey;
    this.model = model ?? process.env.OPENAI_MODEL ?? "gpt-4.1-mini";
    this.baseUrl = (baseUrl ?? process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1").replace(/\/$/, "");
  }

  async complete(messages: LLMMessage[], opts?: { jsonMode?: boolean; temperature?: number }): Promise<string> {
    const body: Record<string, unknown> = {
      model: this.model,
      temperature: opts?.temperature ?? 0.1,
      messages,
    };
    if (opts?.jsonMode) {
      body.response_format = { type: "json_object" };
    }

    const res = await fetch(`${this.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.apiKey}`,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(45000),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`OpenAI API error (${res.status}): ${errText.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    return data.choices?.[0]?.message?.content ?? "";
  }
}

class AnthropicProvider implements LLMProvider {
  readonly name = "anthropic";
  readonly model: string;
  private readonly apiKey: string;
  private readonly baseUrl: string;

  constructor(apiKey: string, model?: string, baseUrl?: string) {
    this.apiKey = apiKey;
    this.model = model ?? process.env.ANTHROPIC_MODEL ?? "claude-sonnet-4-20250514";
    this.baseUrl = (baseUrl ?? "https://api.anthropic.com/v1").replace(/\/$/, "");
  }

  async complete(messages: LLMMessage[], opts?: { jsonMode?: boolean; temperature?: number }): Promise<string> {
    const systemMsg = messages.find((m) => m.role === "system")?.content ?? "";
    const userMessages = messages
      .filter((m) => m.role !== "system")
      .map((m) => ({ role: m.role, content: m.content }));

    const res = await fetch(`${this.baseUrl}/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": this.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: this.model,
        max_tokens: 4096,
        temperature: opts?.temperature ?? 0.1,
        system: systemMsg,
        messages: userMessages,
      }),
      signal: AbortSignal.timeout(45000),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Anthropic API error (${res.status}): ${errText.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      content?: Array<{ type: string; text?: string }>;
    };
    return data.content?.filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n") ?? "";
  }
}

class GeminiProvider implements LLMProvider {
  readonly name = "gemini";
  readonly model: string;
  private readonly apiKey: string;

  constructor(apiKey: string, model?: string) {
    this.apiKey = apiKey;
    this.model = model ?? process.env.GEMINI_MODEL ?? "gemini-2.5-flash";
  }

  async complete(messages: LLMMessage[], opts?: { jsonMode?: boolean; temperature?: number }): Promise<string> {
    const systemMsg = messages.find((m) => m.role === "system")?.content ?? "";
    const userText = messages
      .filter((m) => m.role !== "system")
      .map((m) => m.content)
      .join("\n\n");

    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(this.model)}:generateContent?key=${encodeURIComponent(this.apiKey)}`;
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        systemInstruction: systemMsg ? { parts: [{ text: systemMsg }] } : undefined,
        contents: [{ role: "user", parts: [{ text: userText }] }],
        generationConfig: {
          temperature: opts?.temperature ?? 0.1,
          responseMimeType: opts?.jsonMode ? "application/json" : "text/plain",
        },
      }),
      signal: AbortSignal.timeout(45000),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Gemini API error (${res.status}): ${errText.slice(0, 300)}`);
    }

    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    return data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? "").join("\n") ?? "";
  }
}

class OllamaProvider implements LLMProvider {
  readonly name = "ollama";
  readonly model: string;
  private readonly baseUrl: string;

  constructor(model?: string, baseUrl?: string) {
    this.model = model ?? process.env.OLLAMA_MODEL ?? "qwen2.5-coder:14b";
    this.baseUrl = (baseUrl ?? process.env.OLLAMA_HOST ?? "http://localhost:11434").replace(/\/$/, "");
  }

  async complete(messages: LLMMessage[], opts?: { jsonMode?: boolean; temperature?: number }): Promise<string> {
    const res = await fetch(`${this.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: this.model,
        stream: false,
        format: opts?.jsonMode ? "json" : undefined,
        options: { temperature: opts?.temperature ?? 0.1 },
        messages,
      }),
      signal: AbortSignal.timeout(90000),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Ollama API error (${res.status}): ${errText.slice(0, 300)}`);
    }

    const data = (await res.json()) as { message?: { content?: string } };
    return data.message?.content ?? "";
  }
}

/**
 * Deterministic mock provider for offline testing, demos, and CI pipelines.
 */
class MockLLMProvider implements LLMProvider {
  readonly name = "mock";
  readonly model = "assay-mock-auditor-v1";

  async complete(messages: LLMMessage[]): Promise<string> {
    const userPrompt = messages.find((m) => m.role === "user")?.content ?? "";
    const hasSpec = userPrompt.includes("## SPECIFICATION");
    const mentionsIdempotency = /idempoten/i.test(userPrompt);
    const mentionsTenant = /tenant|org_id|orgId/i.test(userPrompt);

    const mismatches: Array<Record<string, unknown>> = [];
    if (hasSpec && mentionsIdempotency && !/idempotencyKey/i.test(userPrompt.split("## GIT DIFF")[1] ?? "")) {
      mismatches.push({
        kind: "missing-requirement",
        severity: "high",
        requirement: "Idempotency key enforcement on mutating requests",
        detail: "The specification requires idempotency handling, but the diff does not enforce or check an idempotency key.",
      });
    }
    if (hasSpec && mentionsTenant && /SELECT\s+\*/i.test(userPrompt)) {
      mismatches.push({
        kind: "contradiction",
        severity: "critical",
        requirement: "Strict multi-tenant data isolation",
        detail: "A query in the diff selects records without verifying tenant/organization ownership.",
      });
    }

    return JSON.stringify({
      summary: hasSpec
        ? "Completed offline mock spec-vs-diff alignment check."
        : "Completed offline mock semantic assumption review.",
      mismatches,
      assumptions: [
        {
          category: "concurrency-state",
          severity: "medium",
          file: "diff",
          line: 1,
          title: "Assumes sequential execution without concurrent duplicate requests",
          assumption: "Assumes callers will not retry the same request concurrently during network timeouts.",
          failureMode: "Concurrent retries can cause double-writes or inconsistent state.",
          snippet: "(semantic audit)",
        },
      ],
      adversarialTests: [
        {
          file: "diff",
          symbol: "concurrentRetry",
          category: "concurrency",
          description: "Fire two identical requests concurrently to prove idempotency and race safety.",
          suggestedTestCode:
            'const [a, b] = await Promise.all([action(payload), action(payload)]);\nexpect(a).toEqual(b);',
        },
      ],
    });
  }
}

export function createLLMProvider(opts: CreateProviderOptions): LLMProvider | null {
  const provider = opts.provider;
  if (!provider || provider === "none") return null;

  switch (provider) {
    case "mock":
      return new MockLLMProvider();
    case "ollama":
      return new OllamaProvider(opts.model, opts.baseUrl);
    case "openai": {
      const key = process.env.OPENAI_API_KEY;
      if (!key) {
        throw new Error("OPENAI_API_KEY is required when using --llm openai.");
      }
      return new OpenAIProvider(key, opts.model, opts.baseUrl);
    }
    case "anthropic": {
      const key = process.env.ANTHROPIC_API_KEY;
      if (!key) {
        throw new Error("ANTHROPIC_API_KEY is required when using --llm anthropic.");
      }
      return new AnthropicProvider(key, opts.model, opts.baseUrl);
    }
    case "gemini": {
      const key = process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY;
      if (!key) {
        throw new Error("GEMINI_API_KEY (or GOOGLE_API_KEY) is required when using --llm gemini.");
      }
      return new GeminiProvider(key, opts.model);
    }
  }
}
