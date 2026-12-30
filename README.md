# Assay

**Verify what you ship.**  
An open-source, hybrid verification engine built to close the **verification & comprehension gap** in AI-assisted software engineering.

AI coding tools made *generating* plausible code nearly free—shifting the real bottleneck to **enforcing system-wide invariants, surfacing silent assumptions, understanding blast radius, and proving tests actually catch broken logic**.

Assay works **100% offline with deterministic static/AST analysis and isolated mutation testing**, and optionally layers **pluggable LLMs (OpenAI, Anthropic, Gemini, or local Ollama)** for adversarial spec-vs-diff alignment.

---

## What Assay Solves

| AI-Era Failure Mode | How Assay Catches It |
| --- | --- |
| **Architectural drift & broken invariants** | **Executable Guardrails** (`.assay.yml`): import boundaries, function-scoped `require-pattern` invariants (e.g., tenant scoping on DB queries), AST invariants, and diff-size comprehension budgets. |
| **Silent assumptions hidden in plausible diffs** | **Implicit Assumption Detector**: flags non-null assertions, silent error fallbacks, IEEE-754 float math on monetary values, missing HTTP timeouts, unbounded `Promise.all`, wildcard CORS, and hardcoded fallbacks. |
| **Unintended breaking changes & hidden blast radius** | **Static Dependency Graph & API Contract Diff**: maps direct/transitive reverse dependents, impacted entrypoints, touched side effects, and breaking exported signature/route changes against `baseRef`. |
| **Circular testing** (AI writing both code and weak tests) | **Isolated Diff-Targeted Mutation Runner (`assay redteam`)**: surgically mutates changed AST branches/guards in a temporary sandbox and runs your test suite—proving which guards are untested via concrete **survived mutants**, plus detects deleted assertions and `.skip` additions. |
| **Comprehension debt** | **Comprehension Gate Checklist & Interactive HTML Report**: synthesizes diff-specific verification questions humans must answer before merging, with an interactive SVG blast-radius graph and PR sign-off export. |
| **Spec-vs-code drift** | **Hybrid Spec Auditor (`--spec` + `--llm`)**: runs an isolated adversarial prompt comparing your PRD/spec against the git diff to catch missing requirements and unrequested silent behavior. |

---

## Quickstart

```bash
# Install or run directly
npm install -D assay-verify

# Scaffold .assay.yml, GitHub Action workflow, and AI agent hook
npx assay init

# Run full deterministic verification on your current diff (100% offline)
npx assay check

# Compare against main, run isolated mutation testing, and generate an interactive HTML report
npx assay check --base main --redteam --html assay-report.html

# Add hybrid LLM spec alignment (supports openai, anthropic, gemini, ollama, mock)
npx assay check --base main --spec docs/spec.md --llm ollama
```

---

## CLI Commands

- `assay check` — Full unified check: guardrails + implicit assumptions + blast radius + API contract diff (+ optional `--redteam` and `--spec`/`--llm`).
- `assay diff` — Focused assumption, side-effect, API contract, and blast-radius diff review.
- `assay guard` — Run executable architectural and domain guardrails only (supports `--all` for full-repo audits).
- `assay redteam` — Run isolated diff-targeted mutation testing (TS/JS, Python, Go, Rust) and generate adversarial edge-case test scaffolds.
- `assay mcp` — Start Assay's native Model Context Protocol (MCP) stdio server for AI coding agents.
- `assay init` — Auto-detect your test runner and scaffold `.assay.yml`, `.github/workflows/assay.yml`, and `ASSAY_AGENT_HOOK.md`.

### Language Support Matrix

| Language | Imports & Blast Radius | Guardrails & Assumptions | API Contract Diff | Isolated Mutation Testing |
| --- | --- | --- | --- | --- |
| **TypeScript / JavaScript** | Compiler API AST + `tsconfig.json` `paths`/`@/*` + monorepo workspaces | Full AST + multiline Regex + de-noised `!` bounds analysis | Functions, classes, structural interfaces, barrel re-exports, HTTP routes | Parallel Compiler API AST mutator + blast-radius test targeting |
| **Python** | Module & relative imports | Function-scoped invariants, bare `except`, untimed `requests` | Top-level functions & arity/type diffs | Parallel comment/docstring-aware mutator + `pytest -x` targeting |
| **Go** | Package imports | Function-scoped invariants, discarded errors (`_`) | Exported functions & arity/type diffs | Parallel comment/string-aware mutator (incl. `if err != nil`) |
| **Rust** | `use` / `mod` resolution | Function-scoped invariants, `.unwrap()` panics, `unsafe` blocks | `pub fn`, `pub struct`, `pub enum`, `pub trait` | Parallel comment/string-aware mutator (skips `#[cfg(test)]`) |

### Single-Pass Multi-Format Output & CI Integration

```bash
# Emit Terminal + JSON + PR Markdown + SARIF + Interactive HTML in a SINGLE pass
assay check --base origin/main --redteam \
  --json assay.json \
  --markdown pr-comment.md \
  --sarif assay.sarif \
  --html assay-report.html
```

Exit codes: `0` = `PASS` or `WARN` · `1` = `BLOCK` (violation ≥ `--fail-on` threshold or mutation score below `minScore`) · `2` = configuration/runtime error.

### Audited Inline Suppressions (`assay-ignore`)

Legitimate exceptions can be suppressed inline with a justification—and any **newly added** or **unjustified** `assay-ignore` is automatically surfaced as a **`[MUST]` item in the Comprehension Gate Checklist** so AI coding agents can never silently hide violations:

```ts
// assay-ignore assay/no-empty-catch: intentional best-effort temp cleanup
try { fs.unlinkSync(tmpFile); } catch {}
```

---

## Native MCP Server for AI Coding Agents

Connect Assay directly to Claude Code, Cursor, Windsurf, or Antigravity via MCP so agents can check blast radius *before* editing and self-verify *before* finishing:

```json
{
  "mcpServers": {
    "assay": {
      "command": "npx",
      "args": ["-y", "assay-verify", "mcp"]
    }
  }
}
```

**Exposed MCP Tools:**
- `assay_blast_radius` — Inspect direct/transitive dependents & entrypoints *before* modifying a file.
- `assay_check` — Full verification gate returning structured JSON findings & comprehension checklist.
- `assay_guard` — Run `.assay.yml` executable architectural & domain guardrails.
- `assay_diff` — Surface implicit assumptions, side effects, and breaking API contract diffs.
- `assay_redteam` — Execute isolated diff-targeted mutation testing and generate adversarial edge-case probes.

**Exposed MCP Resources:**
- `assay://config` — Reads the active `.assay.yml` ruleset so agents know repo invariants upfront.

---

## Executable Guardrails (`.assay.yml`)

Assay ships with `minimal`, `recommended`, and `strict` presets, plus 6 composable rule types:

```yaml
version: 1
preset: recommended
failOn: high
testCommand: "npm test"

mutation:
  maxMutants: 20
  minScore: 75

rules:
  # 1. Architectural layer boundaries (AST import resolution)
  - id: arch/no-ui-to-db
    name: UI layer must not import database repositories
    type: boundary
    severity: high
    from: ["src/ui/**"]
    disallow: ["src/db/**", "src/repositories/**"]

  # 2. Function-scoped domain invariants
  - id: security/tenant-scoped-queries
    name: Every database query must include tenantId
    type: require-pattern
    severity: critical
    files: ["src/db/**/*.ts"]
    when: "\\b(?:SELECT|UPDATE|DELETE)\\b|\\.query\\s*\\("
    require: "\\b(?:tenantId|org_id)\\b"
    scope: function

  # 3. Forbidden patterns (comment-aware)
  - id: security/no-raw-sql
    name: No SQL string interpolation
    type: forbid-pattern
    severity: critical
    files: ["src/**/*.ts"]
    pattern: "`(?:SELECT|INSERT|UPDATE|DELETE)\\b[^`]*\\$\\{"

  # 4. Semantic AST invariants
  - id: reliability/no-empty-catch
    name: Never silently swallow exceptions
    type: ast-invariant
    check: no-empty-catch
    severity: high

  # 5. Diff hygiene & sensitive path gates
  - id: process/sensitive-paths
    name: Flag changes to billing and auth
    type: file-policy
    severity: medium
    maxChangedLines: 500
    sensitivePaths: ["src/auth/**", "src/billing/**"]
```

---

## Pluggable LLM Providers (Optional)

Assay requires **zero LLM calls** by default. When you want semantic spec-vs-diff auditing, pick any provider:

| Flag | Environment Variable | Default Model |
| --- | --- | --- |
| `--llm openai` | `OPENAI_API_KEY` (optional `OPENAI_BASE_URL`) | `gpt-4.1-mini` |
| `--llm anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-4-20250514` |
| `--llm gemini` | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| `--llm ollama` | `OLLAMA_HOST` (default `http://localhost:11434`) | `qwen2.5-coder:14b` |
| `--llm mock` | *(none — offline deterministic test mode)* | `assay-mock-auditor-v1` |

---

## AI Coding Agent Loop (`AGENTS.md` / `CLAUDE.md`)

> Before finishing a task, call `assay_check` (or run `npx assay check --format json`). Fix all `critical`/`high` guardrail violations and unintended API breakages, review all surfaced `assumptions`, and run `assay_redteam` on business-critical logic to eliminate survived mutants.

---

## GitHub Action

```yaml
- uses: Yoosuph/assay@v1
  with:
    base: origin/${{ github.base_ref }}
    redteam: "true"
    fail-on: high
    html-report: assay-report.html
```

---

## Try the Included Demo

Run Assay against the bundled fintech API example (`examples/fintech-api`), whose unit tests pass while hiding real AI-era defects (a tenant-isolation leak, UI→DB boundary break, floating-point money math, silent catch, missing fetch timeout, and an untested fraud guard caught by mutation testing):

```bash
npm run build
node dist/cli.js check --cwd examples/fintech-api --all --redteam --spec spec.md --llm mock --html /tmp/fintech-report.html
```

---

## License

MIT © Assay Contributors
