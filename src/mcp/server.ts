import path from "node:path";
import type { RunAssayOptions, Severity } from "../types.js";
import { loadConfig } from "../config/loader.js";
import { analyzeRepositoryFiles } from "../core/ast-analyzer.js";
import { computeBlastRadius } from "../core/blast-radius.js";
import { ASSAY_VERSION, runAssay } from "../engine.js";
import { findRepoRoot, walkProjectFiles } from "../utils/git.js";
import { matchAnyGlob, normalizePath } from "../utils/glob.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const MCP_TOOLS = [
  {
    name: "assay_check",
    description:
      "Run Assay's full verification gate on a git diff or repository: executable guardrails, silent assumption detection, reverse-dependency blast radius, breaking API contract detection, comprehension checklist, and optional isolated mutation testing or spec audit.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Project directory path (defaults to server working directory)." },
        baseRef: { type: "string", description: "Git base ref or range to compare against (e.g. 'main', 'HEAD~1')." },
        staged: { type: "boolean", description: "Only inspect staged git changes." },
        allFiles: { type: "boolean", description: "Audit the entire repository instead of only the current diff." },
        files: { type: "array", items: { type: "string" }, description: "Specific relative file paths to verify." },
        specPath: { type: "string", description: "Path to a spec/PRD markdown file for hybrid spec alignment." },
        llmProvider: {
          type: "string",
          enum: ["openai", "anthropic", "gemini", "ollama", "mock", "none"],
          description: "Optional LLM provider for semantic spec auditing (defaults to 'none', 100% offline).",
        },
        redteam: { type: "boolean", description: "Include isolated diff-targeted mutation testing and adversarial probes." },
        testCommand: { type: "string", description: "Override test command used for mutation testing." },
        maxMutants: { type: "number", description: "Maximum number of mutants to execute (default: 15)." },
        failOn: {
          type: "string",
          enum: ["critical", "high", "medium", "low"],
          description: "Minimum severity threshold that causes BLOCK verdict.",
        },
      },
    },
  },
  {
    name: "assay_guard",
    description:
      "Run Assay's deterministic executable architectural and domain guardrails (.assay.yml import boundaries, tenant-scoping invariants, forbidden patterns, AST invariants, and diff-size budgets).",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Project directory path." },
        baseRef: { type: "string", description: "Git base ref to diff against." },
        allFiles: { type: "boolean", description: "Scan all files in the repository." },
        files: { type: "array", items: { type: "string" }, description: "Specific files to check." },
      },
    },
  },
  {
    name: "assay_diff",
    description:
      "Analyze a diff for silent implicit assumptions, touched side effects, breaking exported API changes, circular-testing risks, and downstream blast radius.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Project directory path." },
        baseRef: { type: "string", description: "Git base ref to diff against." },
        staged: { type: "boolean", description: "Only inspect staged git changes." },
        files: { type: "array", items: { type: "string" }, description: "Specific files to inspect." },
      },
    },
  },
  {
    name: "assay_redteam",
    description:
      "Run isolated diff-targeted mutation testing (TypeScript, JavaScript, Python, Go, Rust) in a temporary sandbox to expose untested branches/guards, plus generate adversarial edge-case test probes.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Project directory path." },
        baseRef: { type: "string", description: "Git base ref to scope mutations to changed lines." },
        allFiles: { type: "boolean", description: "Mutate across the whole repository up to maxMutants." },
        files: { type: "array", items: { type: "string" }, description: "Specific files to mutate." },
        testCommand: { type: "string", description: "Test command to execute against each mutant." },
        maxMutants: { type: "number", description: "Maximum number of mutants to test (default: 15)." },
      },
    },
  },
  {
    name: "assay_blast_radius",
    description:
      "Inspect the static reverse-dependency blast radius for one or more files BEFORE editing them: returns direct dependents, transitive dependents, impacted entrypoints, and touched side effects.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Project directory path." },
        files: {
          type: "array",
          items: { type: "string" },
          description: "Relative file path(s) you plan to edit.",
        },
      },
      required: ["files"],
    },
  },
];

function asString(val: unknown): string | undefined {
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

function asBool(val: unknown): boolean | undefined {
  return typeof val === "boolean" ? val : undefined;
}

function asNumber(val: unknown): number | undefined {
  return typeof val === "number" && Number.isFinite(val) ? val : undefined;
}

function asStringArray(val: unknown): string[] | undefined {
  if (!Array.isArray(val)) return undefined;
  const arr = val.filter((x): x is string => typeof x === "string");
  return arr.length > 0 ? arr : undefined;
}

async function handleToolCall(
  defaultCwd: string,
  name: string,
  args: Record<string, unknown>
): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
  const cwd = path.resolve(asString(args.cwd) ?? defaultCwd);

  try {
    if (name === "assay_blast_radius") {
      const files = asStringArray(args.files) ?? [];
      if (files.length === 0) {
        return {
          isError: true,
          content: [{ type: "text", text: "Error: `files` must be a non-empty array of relative file paths." }],
        };
      }
      const repoRoot = findRepoRoot(cwd);
      const { config } = loadConfig(repoRoot);
      const ignorePatterns = config.ignore ?? [];
      const allRepoFiles = walkProjectFiles(repoRoot, ignorePatterns).filter(
        (f) => ignorePatterns.length === 0 || !matchAnyGlob(f, ignorePatterns)
      );
      const repoAnalyses = analyzeRepositoryFiles(repoRoot, allRepoFiles);
      const syntheticDiff = files.map((f) => ({
        path: normalizePath(f),
        oldPath: null,
        status: "modified" as const,
        isBinary: false,
        additions: 0,
        deletions: 0,
        hunks: [],
        addedLineNumbers: new Set<number>(),
        removedLineNumbers: new Set<number>(),
      }));
      const blast = computeBlastRadius(syntheticDiff, repoAnalyses, {
        entrypoints: config.entrypoints,
      });
      return {
        content: [{ type: "text", text: JSON.stringify(blast, null, 2) }],
      };
    }

    const baseOpts: RunAssayOptions = {
      cwd,
      baseRef: asString(args.baseRef),
      staged: asBool(args.staged),
      allFiles: asBool(args.allFiles),
      files: asStringArray(args.files),
      specPath: asString(args.specPath),
      llmProvider: asString(args.llmProvider) as RunAssayOptions["llmProvider"],
      testCommand: asString(args.testCommand),
      maxMutants: asNumber(args.maxMutants) ?? 15,
      failOn: asString(args.failOn) as Severity | undefined,
    };

    if (name === "assay_check") {
      const report = await runAssay({
        ...baseOpts,
        runGuardrails: true,
        runDiffAnalysis: true,
        runRedteam: Boolean(asBool(args.redteam)),
      });
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    }

    if (name === "assay_guard") {
      const report = await runAssay({
        ...baseOpts,
        runGuardrails: true,
        runDiffAnalysis: false,
        runRedteam: false,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                verdict: report.summary.verdict,
                blockingViolations: report.summary.blockingViolations,
                guardrails: report.guardrails,
                apiBreakages: report.apiBreakages,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    if (name === "assay_diff") {
      const report = await runAssay({
        ...baseOpts,
        runGuardrails: false,
        runDiffAnalysis: true,
        runRedteam: false,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                summary: report.summary,
                assumptions: report.assumptions,
                apiBreakages: report.apiBreakages,
                blastRadius: report.blastRadius,
                comprehensionChecklist: report.comprehensionChecklist,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    if (name === "assay_redteam") {
      const report = await runAssay({
        ...baseOpts,
        runGuardrails: false,
        runDiffAnalysis: false,
        runRedteam: true,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(report.mutation ?? { skippedReason: "Mutation runner returned no data." }, null, 2),
          },
        ],
      };
    }

    return {
      isError: true,
      content: [{ type: "text", text: `Unknown Assay MCP tool: ${name}` }],
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      isError: true,
      content: [{ type: "text", text: `Assay tool error: ${message}` }],
    };
  }
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
  defaultCwd: string
): Promise<JsonRpcResponse | null> {
  // Notifications have no id and expect no response
  if (req.id === undefined) {
    return null;
  }

  const id = req.id;

  try {
    switch (req.method) {
      case "initialize": {
        const clientVersion = asString(req.params?.protocolVersion) ?? "2024-11-05";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: clientVersion,
            capabilities: {
              tools: {},
              resources: {},
            },
            serverInfo: {
              name: "assay",
              version: ASSAY_VERSION,
            },
          },
        };
      }

      case "ping":
        return { jsonrpc: "2.0", id, result: {} };

      case "tools/list":
        return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };

      case "tools/call": {
        const toolName = asString(req.params?.name);
        if (!toolName) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Missing tool name in tools/call" },
          };
        }
        const toolArgs =
          req.params?.arguments && typeof req.params.arguments === "object"
            ? (req.params.arguments as Record<string, unknown>)
            : {};
        const result = await handleToolCall(defaultCwd, toolName, toolArgs);
        return { jsonrpc: "2.0", id, result };
      }

      case "resources/list":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            resources: [
              {
                uri: "assay://config",
                name: "Effective Assay Guardrails & Config",
                description: "The active .assay.yml configuration and merged guardrail rules for this repository.",
                mimeType: "application/json",
              },
            ],
          },
        };

      case "resources/read": {
        const uri = asString(req.params?.uri);
        if (uri !== "assay://config") {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: `Resource not found: ${uri ?? "(empty)"}` },
          };
        }
        const repoRoot = findRepoRoot(defaultCwd);
        const loaded = loadConfig(repoRoot);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [
              {
                uri: "assay://config",
                mimeType: "application/json",
                text: JSON.stringify(
                  {
                    repoRoot,
                    configPath: loaded.configPath,
                    preset: loaded.config.preset,
                    failOn: loaded.config.failOn,
                    rules: loaded.effectiveRules,
                  },
                  null,
                  2
                ),
              },
            ],
          },
        };
      }

      default:
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${req.method}` },
        };
    }
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message },
    };
  }
}

type McpFraming = "newline" | "content-length";

function writeFramedResponse(resp: JsonRpcResponse, framing: McpFraming): void {
  const json = JSON.stringify(resp);
  if (framing === "content-length") {
    const byteLen = Buffer.byteLength(json, "utf8");
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

/**
 * Starts Assay's Model Context Protocol server over stdio.
 * Automatically negotiates both modern newline-delimited JSON-RPC (MCP 2024-11-05+)
 * and LSP-style `Content-Length` header framing per message.
 */
export function startMcpServer(defaultCwd: string): void {
  let buf: Buffer = Buffer.alloc(0);

  const dispatchPayload = (rawJson: string, framing: McpFraming): void => {
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(rawJson) as JsonRpcRequest;
    } catch {
      writeFramedResponse(
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        },
        framing
      );
      return;
    }

    void handleMcpRequest(parsed, defaultCwd).then((resp) => {
      if (resp) {
        writeFramedResponse(resp, framing);
      }
    });
  };

  process.stdin.on("data", (chunk: Buffer | string) => {
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    buf = Buffer.concat([buf, incoming]);

    while (buf.length > 0) {
      // Trim leading whitespace/newlines between messages
      let firstNonWs = 0;
      while (
        firstNonWs < buf.length &&
        (buf[firstNonWs] === 0x20 ||
          buf[firstNonWs] === 0x09 ||
          buf[firstNonWs] === 0x0d ||
          buf[firstNonWs] === 0x0a)
      ) {
        firstNonWs += 1;
      }
      if (firstNonWs > 0) {
        buf = buf.subarray(firstNonWs);
      }
      if (buf.length === 0) break;

      // Detect LSP-style `Content-Length:` header framing
      const headPreview = buf.subarray(0, Math.min(buf.length, 32)).toString("ascii");
      if (/^content-length\s*:/i.test(headPreview)) {
        const crlfSep = buf.indexOf("\r\n\r\n");
        const lfSep = buf.indexOf("\n\n");
        let sepIdx = -1;
        let sepLen = 4;
        if (crlfSep !== -1 && (lfSep === -1 || crlfSep < lfSep)) {
          sepIdx = crlfSep;
          sepLen = 4;
        } else if (lfSep !== -1) {
          sepIdx = lfSep;
          sepLen = 2;
        }
        if (sepIdx === -1) break; // Wait for complete header block

        const headerText = buf.subarray(0, sepIdx).toString("ascii");
        const lenMatch = headerText.match(/content-length\s*:\s*(\d+)/i);
        if (!lenMatch) {
          // Malformed header; discard header block
          buf = buf.subarray(sepIdx + sepLen);
          continue;
        }
        const contentLen = Number.parseInt(lenMatch[1]!, 10);
        const bodyStart = sepIdx + sepLen;
        const bodyEnd = bodyStart + contentLen;
        if (buf.length < bodyEnd) break; // Wait for complete UTF-8 byte payload

        const payload = buf.subarray(bodyStart, bodyEnd).toString("utf8");
        buf = buf.subarray(bodyEnd);
        dispatchPayload(payload, "content-length");
        continue;
      }

      // Otherwise parse newline-delimited JSON-RPC 2.0
      const nlIdx = buf.indexOf(0x0a);
      if (nlIdx === -1) break; // Wait for terminating newline
      const line = buf.subarray(0, nlIdx).toString("utf8").trim();
      buf = buf.subarray(nlIdx + 1);
      if (line) {
        dispatchPayload(line, "newline");
      }
    }
  });

  process.stderr.write(`Assay MCP server v${ASSAY_VERSION} listening on stdio (cwd: ${defaultCwd})\n`);
}
