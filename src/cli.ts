#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import type { RunAssayOptions, Severity } from "./types.js";
import { ASSAY_VERSION, runAssay } from "./engine.js";
import { detectTestCommand } from "./config/loader.js";
import { startMcpServer } from "./mcp/server.js";
import { formatHtmlReport } from "./reporters/html.js";
import { formatMarkdownReport } from "./reporters/markdown.js";
import { formatSarifReport } from "./reporters/sarif.js";
import { formatTerminalReport } from "./reporters/terminal.js";
import { findRepoRoot } from "./utils/git.js";

type OutputFormat = "terminal" | "json" | "markdown" | "sarif" | "html";

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];
  let command = "check";

  const valueFlags = new Set([
    "base",
    "format",
    "html",
    "markdown",
    "sarif",
    "json",
    "out",
    "config",
    "spec",
    "llm",
    "model",
    "test-cmd",
    "max-mutants",
    "concurrency",
    "files",
    "fail-on",
    "cwd",
  ]);

  let i = 0;
  if (argv[0] && !argv[0].startsWith("-")) {
    command = argv[0];
    i = 1;
  }

  for (; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        flags[key] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        if (valueFlags.has(key) && argv[i + 1] && !argv[i + 1]!.startsWith("-")) {
          flags[key] = argv[i + 1]!;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  return { command, positionals, flags };
}

function printHelp(): void {
  console.log(`
Assay v${ASSAY_VERSION} — Verify what you ship.
Executable guardrails, assumption & blast-radius diff review, and adversarial mutation verification.

USAGE:
  assay <command> [options] [files...]

COMMANDS:
  check      Full verification (guardrails + assumptions + blast radius + API contracts + optional redteam/spec)
  diff       Assumption, side-effect, API contract, and blast-radius diff review
  guard      Executable architectural guardrails check
  redteam    Diff-targeted mutation testing (TS/JS, Python, Go, Rust) & adversarial edge-case test probes
  mcp        Start Model Context Protocol (MCP) stdio server for AI coding agents
  init       Scaffold .assay.yml, GitHub Action workflow, and AI agent verification hook

OPTIONS:
  --base <ref>             Compare against git ref (uses merge-base) or range (e.g. origin/main, A..B)
  --staged                 Analyze staged git changes only
  --all                    Scan the entire repository instead of only the current diff
  --files <paths>          Comma-separated relative file paths (or pass positional file arguments)
  --config <path>          Path to .assay.yml config file
  --spec <path>            Path to specification / PRD markdown for hybrid spec-vs-diff audit
  --llm <provider>         Enable hybrid LLM audit: openai | anthropic | gemini | ollama | mock | none
  --model <name>           Override LLM model name
  --redteam                Include isolated mutation testing & adversarial probes during \`check\`
  --test-cmd <cmd>         Test command for mutation runner (auto-detected if omitted)
  --max-mutants <n>        Maximum mutants to evaluate (default: 20)
  --concurrency <n>        Parallel sandbox workers for mutation testing (default: up to 4 cores)
  --fail-on <severity>     Exit code 1 threshold: critical | high | medium | low (default: high)
  --format <fmt>           Primary output format: terminal | json | markdown | sarif | html (default: terminal)
  --out <path>             Write primary formatted output to <path>
  --html <path>            Also write standalone interactive HTML report in the same pass
  --markdown <path>        Also write GitHub PR Markdown report in the same pass
  --sarif <path>           Also write SARIF v2.1.0 report in the same pass
  --json <path>            Also write JSON report in the same pass
  --cwd <dir>              Run against a target directory (default: current directory)
  -v, --version            Show version
  -h, --help               Show help

EXAMPLES:
  assay check --base main
  assay check --redteam --html assay-report.html
  assay check --base main --spec docs/spec.md --llm ollama --format markdown
  assay guard --all --format sarif --out assay.sarif
  assay redteam --test-cmd "npm test" --max-mutants 15
  assay mcp --cwd .
  assay init
`);
}

function runInit(cwd: string): void {
  const repoRoot = findRepoRoot(cwd);
  const detectedTest = detectTestCommand(repoRoot) ?? "npm test";
  const assayConfigPath = path.join(repoRoot, ".assay.yml");
  const workflowDir = path.join(repoRoot, ".github", "workflows");
  const workflowPath = path.join(workflowDir, "assay.yml");
  const agentSnippetPath = path.join(repoRoot, "ASSAY_AGENT_HOOK.md");

  if (!fs.existsSync(assayConfigPath)) {
    const starterYaml = `# Assay Verification Configuration — https://github.com/Yoosuph/assay
version: 1
preset: recommended # minimal | recommended | strict
failOn: high        # critical | high | medium | low
testCommand: "${detectedTest}"

ignore:
  - "dist/**"
  - "coverage/**"
  - "**/*.min.js"

mutation:
  maxMutants: 20
  timeoutMs: 15000
  minScore: 70

# Add project-specific architectural & domain invariants below:
rules:
  - id: arch/no-ui-to-db
    name: UI layer must not import database layer directly
    type: boundary
    severity: high
    from: ["src/ui/**", "src/components/**"]
    disallow: ["src/db/**", "src/repositories/**"]
    remediation: "Call a service or API endpoint instead of importing DB modules in UI code."

  - id: security/tenant-scoped-queries
    name: Repository queries must enforce tenant scoping
    type: require-pattern
    severity: critical
    files: ["src/repositories/**/*.ts"]
    when: "\\b(?:SELECT|UPDATE|DELETE)\\b|\\.query\\s*\\("
    require: "\\b(?:tenantId|orgId|org_id|tenant_id)\\b"
    scope: function
    remediation: "Always scope repository queries by tenantId / orgId to prevent cross-tenant leaks."
`;
    fs.writeFileSync(assayConfigPath, starterYaml, "utf8");
    console.log(`Created ${path.relative(cwd, assayConfigPath) || ".assay.yml"}`);
  } else {
    console.log(`.assay.yml already exists — skipped.`);
  }

  if (!fs.existsSync(workflowPath)) {
    fs.mkdirSync(workflowDir, { recursive: true });
    const workflowYaml = `name: Assay Verification Gate

on:
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Run Assay Verification
        run: |
          npx assay-verify check \\
            --base origin/\${{ github.base_ref }} \\
            --format markdown \\
            --out assay-pr-comment.md \\
            --html assay-report.html

      - name: Upload Interactive Report Artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: assay-verification-report
          path: assay-report.html
`;
    fs.writeFileSync(workflowPath, workflowYaml, "utf8");
    console.log(`Created ${path.relative(cwd, workflowPath)}`);
  } else {
    console.log(`.github/workflows/assay.yml already exists — skipped.`);
  }

  if (!fs.existsSync(agentSnippetPath)) {
    const hookDoc = `# AI Coding Agent Verification Loop (Assay)

## Option 1: Native MCP Server (Recommended)
Add Assay to your MCP client configuration (Claude Code, Cursor, Windsurf, Antigravity):

\`\`\`json
{
  "mcpServers": {
    "assay": {
      "command": "npx",
      "args": ["-y", "assay-verify", "mcp"]
    }
  }
}
\`\`\`

This gives agents native tools: \`assay_blast_radius\`, \`assay_guard\`, \`assay_diff\`, \`assay_check\`, and \`assay_redteam\`, plus the \`assay://config\` guardrail resource.

## Option 2: CLI Instruction Hook (\`AGENTS.md\` / \`CLAUDE.md\` / \`.cursorrules\`)

\`\`\`markdown
## Mandatory Verification Before Finishing
Before declaring any code change complete:
1. Run \`npx assay check --format json\` (or call \`assay_check\`) and resolve every \`critical\` or \`high\` guardrail violation and unintended API breakage.
2. Review all surfaced \`assumptions\` and either enforce them explicitly in code (runtime validation / fail-closed guards) or document them in your summary.
3. For security, auth, billing, or core logic changes, run \`npx assay redteam\` (or call \`assay_redteam\`) and eliminate survived mutants by adding targeted edge-case tests.
\`\`\`
`;
    fs.writeFileSync(agentSnippetPath, hookDoc, "utf8");
    console.log(`Created ${path.relative(cwd, agentSnippetPath)}`);
  }

  console.log("\nAssay initialized! Run `assay check` on your next diff or `assay mcp` for agent integration.");
}

async function main(): Promise<void> {
  const { command, positionals, flags } = parseCliArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(ASSAY_VERSION);
    process.exit(0);
  }
  if (flags.help || command === "help") {
    printHelp();
    process.exit(0);
  }

  const cwd = typeof flags.cwd === "string" ? path.resolve(flags.cwd) : process.cwd();

  if (command === "init") {
    runInit(cwd);
    process.exit(0);
  }

  if (command === "mcp") {
    startMcpServer(cwd);
    return;
  }

  const validCommands = new Set(["check", "diff", "guard", "redteam"]);
  if (!validCommands.has(command)) {
    console.error(`Unknown command: "${command}". Run \`assay --help\` for usage.`);
    process.exit(2);
  }

  const format = (typeof flags.format === "string" ? flags.format : "terminal") as OutputFormat;
  if (!["terminal", "json", "markdown", "sarif", "html"].includes(format)) {
    console.error(`Invalid --format "${format}". Expected: terminal | json | markdown | sarif | html`);
    process.exit(2);
  }

  const failOn = typeof flags["fail-on"] === "string" ? (flags["fail-on"] as Severity) : undefined;
  const maxMutants =
    typeof flags["max-mutants"] === "string" ? Number.parseInt(flags["max-mutants"], 10) : undefined;
  const concurrency =
    typeof flags.concurrency === "string" ? Number.parseInt(flags.concurrency, 10) : undefined;

  const flagFiles =
    typeof flags.files === "string"
      ? flags.files.split(",").map((s) => s.trim()).filter(Boolean)
      : [];
  const combinedFiles = [...positionals, ...flagFiles];

  const opts: RunAssayOptions = {
    cwd,
    baseRef: typeof flags.base === "string" ? flags.base : undefined,
    staged: Boolean(flags.staged),
    allFiles: Boolean(flags.all),
    files: combinedFiles.length > 0 ? combinedFiles : undefined,
    configPath: typeof flags.config === "string" ? flags.config : undefined,
    specPath: typeof flags.spec === "string" ? flags.spec : undefined,
    runGuardrails: command === "check" || command === "guard",
    runDiffAnalysis: command === "check" || command === "diff",
    runRedteam: command === "redteam" || Boolean(flags.redteam),
    testCommand: typeof flags["test-cmd"] === "string" ? flags["test-cmd"] : undefined,
    maxMutants: Number.isFinite(maxMutants) ? maxMutants : undefined,
    concurrency: Number.isFinite(concurrency) ? concurrency : undefined,
    llmProvider: typeof flags.llm === "string" ? (flags.llm as RunAssayOptions["llmProvider"]) : undefined,
    llmModel: typeof flags.model === "string" ? flags.model : undefined,
    failOn,
  };

  const writeArtifact = (targetRelOrAbs: string, body: string, label?: string) => {
    const abs = path.resolve(cwd, targetRelOrAbs);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body, "utf8");
    if (label) {
      console.error(`Wrote ${label} report to ${abs}`);
    }
  };

  try {
    const report = await runAssay(opts);

    let output: string;
    switch (format) {
      case "json":
        output = JSON.stringify(report, null, 2);
        break;
      case "markdown":
        output = formatMarkdownReport(report);
        break;
      case "sarif":
        output = formatSarifReport(report);
        break;
      case "html":
        output = formatHtmlReport(report);
        break;
      case "terminal":
      default:
        output = formatTerminalReport(report);
        break;
    }

    if (typeof flags.out === "string") {
      writeArtifact(flags.out, output, format !== "json" ? format : undefined);
    } else {
      process.stdout.write(output + (output.endsWith("\n") ? "" : "\n"));
    }

    if (typeof flags.html === "string") {
      writeArtifact(flags.html, formatHtmlReport(report), "interactive HTML");
    }
    if (typeof flags.markdown === "string") {
      writeArtifact(flags.markdown, formatMarkdownReport(report), "Markdown");
    }
    if (typeof flags.sarif === "string") {
      writeArtifact(flags.sarif, formatSarifReport(report), "SARIF");
    }
    if (typeof flags.json === "string") {
      writeArtifact(flags.json, JSON.stringify(report, null, 2));
    }

    process.exit(report.summary.verdict === "BLOCK" ? 1 : 0);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Assay error: ${message}`);
    process.exit(2);
  }
}

void main();
