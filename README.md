# Assay (`v0.3.0` — Native Rust Engine)

**Verify what you ship.**  
A blazing-fast, open-source **native Rust** verification & comprehension engine built to close the **verification and comprehension gap** in AI-assisted software engineering.

AI coding agents made *generating* plausible code nearly free—shifting the real engineering bottleneck to **enforcing system-wide architectural invariants, surfacing silent assumptions, mapping blast radius, and proving your test suite actually catches broken logic**.

Assay runs **100% offline in milliseconds** using compiled **Tree-sitter AST grammars (TypeScript, JavaScript, Python, Go, and Rust)**, `rayon` multi-core data parallelism, linear-time `RegexSet` SIMD automata, and isolated parallel mutation sandboxes—with optional pluggable LLMs (`openai`, `anthropic`, `gemini`, `ollama`, `mock`) for adversarial spec-vs-diff alignment.

---

## Performance: Native Rust (`v0.3.0`) vs. TypeScript (`v0.2.0`)

Rebuilding Assay in native Rust eliminated Node/TypeScript Compiler startup overhead and parallelized AST parsing, file walking (`ignore`), and side-effect scanning (`regex::RegexSet`) across CPU cores:

| Workload | Native Rust (`v0.3.0`) | TypeScript (`v0.2.0`) | Speedup |
| --- | ---: | ---: | ---: |
| **CLI Cold Start (`assay --version`)** | **4.3 ms** | 775.9 ms | **182.3× faster** |
| **`fintech-api` Full Check + Spec Audit (`--all --spec`)** | **51.0 ms** | 915.2 ms | **17.9× faster** |
| **120-File TypeScript Graph, AST & Guardrail Check** | **139.1 ms** | 1,102.5 ms | **7.9× faster** |
| **Full Assay Repo Self-Audit (36 files, ~14,060 LOC)** | **159.3 ms** | 1,026.0 ms | **6.4× faster** |
| **`fintech-api` Parallel Mutation Red-Team (8 mutants)** | **1,275.0 ms** | 1,667.1 ms | **1.3× faster** |

---

## What Assay Solves

| AI-Era Failure Mode | How Assay Catches It |
| --- | --- |
| **Architectural drift & broken invariants** | **Executable Guardrails** (`.assay.yml`): AST import boundaries, 5-language Tree-sitter function-scoped `require-pattern` rules (e.g., tenant scoping on DB queries), single/multiline `forbid-pattern`, semantic `ast-invariant`, and diff-size comprehension budgets. |
| **Silent assumptions hidden in plausible diffs** | **Implicit Assumption Detector**: flags unguarded non-null `!` assertions (with AST loop-bounds de-noising), silent error swallowing, IEEE-754 float math on money, untimed HTTP requests, module-level mutable state, wildcard CORS, and runtime Rust `.unwrap()` / `unsafe` blocks. |
| **Unintended breaking changes & hidden blast radius** | **Reverse-Dependency Graph & API Contract Diff**: `git merge-base`-aware exported signature/route/barrel re-export/structural TypeScript `interface` breakage detection, `tsconfig.json` `paths` (`@/*`) & monorepo workspace resolution, and 10-category SIMD side-effect tagging. |
| **Circular testing** (AI writing both code and weak tests) | **Parallel 2-Tier Blast-Radius Mutation Runner (`assay redteam`)**: surgically mutates Tree-sitter AST branches/boundaries/guards in isolated worker sandboxes (`CARGO_TARGET_DIR`-isolated, symlinked dependencies), runs closest unit tests with fail-fast (`--bail`), escalates survivors to transitive tests, and flags deleted assertions or `.skip` additions. |
| **Silent suppression abuse** | **Audited `assay-ignore` Directives**: inline `// assay-ignore` and `# assay-ignore` comments suppress false positives while automatically promoting newly added or unjustified suppressions to **`[MUST]` items in the Comprehension Gate Checklist**. |
| **Comprehension debt** | **Comprehension Gate Checklist & Zero-CDN Interactive HTML Dashboard**: generates diff-specific verification questions, curved SVG blast-radius dependency graphs, mutant diff cards, and one-click PR sign-off Markdown export. |

---

## Installation & Quickstart

```bash
# Install native binary via Cargo
cargo install --git https://github.com/Yoosuph/assay.git

# Or build from source
git clone https://github.com/Yoosuph/assay.git
cd assay
cargo build --release

# Scaffold .assay.yml in your repository
assay init

# Run full deterministic verification on your current git diff (100% offline)
assay check

# Compare against main (merge-base aware), run parallel mutation testing, and emit all artifacts in ONE pass
assay check --base main --redteam \
  --json assay.json \
  --markdown pr-comment.md \
  --sarif assay.sarif \
  --html assay-report.html

# Add hybrid LLM specification alignment (openai | anthropic | gemini | ollama | mock)
assay check --base main --spec docs/spec.md --llm ollama
```

---

## CLI Commands

- `assay check` — Full multi-layer verification: guardrails + implicit assumptions + blast radius + API contract diff (+ optional `--redteam` and `--spec`/`--llm`).
- `assay guard` — Fast architectural & domain guardrail check only (`--all` or `--files` supported).
- `assay diff` — Implicit assumptions, side-effect tags, breaking API contract diffs, and reverse-dependency blast radius.
- `assay redteam` — Isolated parallel 2-tier blast-radius-targeted Tree-sitter mutation testing + deterministic adversarial edge-case test probes.
- `assay mcp` — Native Model Context Protocol (`MCP`) stdio server supporting **both** newline-delimited JSON-RPC (`2024-11-05`+) and LSP `Content-Length` framing.
- `assay init` — Auto-detect your test runner and scaffold `.assay.yml` (`--preset minimal|recommended|strict`).

### Multi-Language Native Tree-sitter Support

| Language | Imports & Blast Radius | Guardrails & Assumptions | API Contract Diff | Isolated AST Mutation Testing |
| --- | --- | --- | --- | --- |
| **TypeScript / JavaScript** | Tree-sitter AST + `tsconfig.json` `paths`/`@/*` + monorepo workspaces | Function spans, multiline regex, AST invariants, bounds-checked `!` de-noising | Functions, classes, structural interfaces, barrel re-exports, HTTP routes | Tree-sitter AST mutator + 2-tier `vitest`/`jest`/`node --test` targeting |
| **Python** | Module & relative `from .pkg import x` resolution | Tree-sitter `def` spans, broad `except`, untimed `requests` | Top-level functions, required/default params, type annotations | Tree-sitter AST mutator (`comparison_operator`, `boolean_operator`, `not`, `if`) + `pytest -x` |
| **Go** | Local module/package import resolution | Tree-sitter `func` spans, blank-identifier `_` error discard | Exported functions & parameter/return signature diffs | Tree-sitter AST mutator (skips `if init; cond` initializers to preserve Go build validity) |
| **Rust** | `crate::` / `super::` / `self::` / `mod` resolution | Tree-sitter `fn` spans, runtime `.unwrap()` & `unsafe` detection | `pub fn`, `pub struct`, `pub enum`, `pub trait`, `Option<T>` optionality | Tree-sitter AST mutator (skips `#[cfg(test)]` & `if let`) + per-worker `CARGO_TARGET_DIR` |

---

## Native MCP Server for AI Coding Agents

Connect Assay directly to Claude Code, Cursor, Windsurf, or Antigravity so AI coding agents inspect blast radius *before* editing and verify invariants *before* completing tasks:

```json
{
  "mcpServers": {
    "assay": {
      "command": "assay",
      "args": ["mcp"]
    }
  }
}
```

**Exposed MCP Tools:** `assay_check`, `assay_guard`, `assay_diff`, `assay_redteam`, `assay_blast_radius`  
**Exposed MCP Resource:** `assay://config`

---

## Executable Guardrails (`.assay.yml`)

Assay ships with `minimal`, `recommended`, and `strict` presets plus 6 declarative rule types (`boundary`, `require-pattern`, `forbid-pattern`, `ast-invariant`, `file-policy`, `api-contract`). All patterns use Rust's linear-time `O(N)` regex engine (guaranteed immune to catastrophic ReDoS backtracking):

```yaml
version: 1
preset: recommended
failOn: high
testCommand: "cargo test"

mutation:
  maxMutants: 25
  timeoutMs: 15000
  minScore: 75

rules:
  - id: arch/no-ui-to-db
    name: UI layer must not import database repositories directly
    type: boundary
    severity: high
    from: ["src/ui/**"]
    disallow: ["src/db/**", "src/repositories/**"]

  - id: security/tenant-scoped-queries
    name: Every database query function must enforce tenantId scoping
    type: require-pattern
    severity: critical
    files: ["src/db/**/*.{ts,js,py,go,rs}"]
    when: "\\b(?:SELECT|UPDATE|DELETE)\\b|\\.query\\s*\\("
    require: "\\b(?:tenantId|tenant_id)\\b"
    scope: function

  - id: security/no-raw-sql
    name: No multiline SQL string interpolation
    type: forbid-pattern
    severity: critical
    files: ["src/**/*.{ts,js,py,rs}"]
    pattern: "(?:`\\s*(?:SELECT|INSERT|UPDATE|DELETE)\\b[^`]*\\$\\{|format!\\(\\s*\"\\s*(?:SELECT|INSERT|UPDATE|DELETE)\\b[^\"]*\\{)"
    multiline: true
```

---

## Try the Included Demo

Run the native Rust binary against the bundled fintech API example (`examples/fintech-api`), whose unit tests pass 100% while hiding realistic AI-era defects (a cross-tenant SQL leak, UI→DB boundary violation, IEEE-754 float money math, silent `catch {}`, untimed `fetch()`, and weak test assertions exposed by surviving mutants):

```bash
./target/release/assay check \
  --cwd examples/fintech-api \
  --all \
  --redteam \
  --spec spec.md \
  --llm mock \
  --html /tmp/fintech-report.html
```

---

## License

MIT © Yoosuph & Assay Contributors
