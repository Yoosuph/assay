# Contributing to Assay

Thank you for helping advance high-speed software verification for AI-era codebases!

## Development Setup

Assay (`assay-verify`) is written in **native Rust** (`edition = "2021"`) using compiled C/Rust Tree-sitter grammars, `rayon` data parallelism, `ignore` parallel file walking, and `regex::RegexSet` SIMD automata.

```bash
git clone https://github.com/Yoosuph/assay.git
cd assay
cargo build --release
cargo test
./target/release/assay check --all
```

## Architecture Overview

- `src/types.rs` — Strongly-typed report, configuration, AST, and rule schemas (`serde` camelCase JSON/YAML compatible)
- `src/git.rs` & `src/diff.rs` — Monorepo `.assay.yml`-aware repo root discovery, `git merge-base` branch diffing, and ripgrep `ignore::WalkBuilder` parallel walker
- `src/ast.rs` — Multi-core `rayon` native Tree-sitter AST analyzer for TypeScript, JavaScript, Python, Go, and Rust + `tsconfig.json` `paths` / monorepo workspace resolver + single-pass `RegexSet` side-effect detector
- `src/blast_radius.rs` — Reverse-dependency BFS graph, impacted entrypoints, and circular-test / deleted-assertion warnings
- `src/guardrails.rs` — Declarative guardrail rule engine (`boundary`, `require-pattern` with 5-language Tree-sitter function spans, single/multiline `forbid-pattern`, Tree-sitter `ast-invariant`, `file-policy`)
- `src/assumptions.rs` — Cross-language AST + pattern implicit assumption detector with bounds-checked `!` de-noising
- `src/suppressions.rs` — Audited inline `// assay-ignore` and `# assay-ignore` parser & Comprehension Gate promotion
- `src/api_contract.rs` — Base-ref vs. working-tree exported symbol, barrel re-export, parameter, and structural TypeScript `interface` breakage detector
- `src/mutator.rs` & `src/probes.rs` — 5-language Tree-sitter AST mutant generator, 2-tier blast-radius-targeted parallel sandbox test runner, and deterministic edge-case test probe generator
- `src/llm.rs` — Optional `ureq` HTTP spec-vs-diff alignment adapters (`openai`, `anthropic`, `gemini`, `ollama`, `mock`)
- `src/reporters/` — Pure Terminal, Markdown PR, SARIF v2.1.0, and zero-CDN interactive HTML dashboard formatters
- `src/mcp.rs` — Dual-framing (`\n` JSON-RPC + LSP `Content-Length`) Model Context Protocol stdio server
- `src/engine.rs` & `src/main.rs` — Single-pass verification orchestrator and `clap` CLI

## Guiding Principles

1. **Deterministic first, LLM second.** Every core capability must work 100% offline with concrete evidence (Tree-sitter AST spans, dependency edges, API signature diffs, survived mutants) before adding probabilistic LLM layers.
2. **Never corrupt the user's workspace.** Parallel mutation workers always execute in isolated temporary sandboxes and clean up unconditionally.
3. **Sub-50ms interactive speed.** Use linear-time `regex` automata (no backtracking lookarounds) and `rayon` multi-core parallelism so developers and AI coding agents via MCP can run Assay inside tight edit loops.
4. **High signal, low noise.** Prefer fewer, undeniably actionable findings over noisy style lints.

## Submitting Pull Requests

1. Create a feature branch and add integration tests in `tests/integration_tests.rs`.
2. Verify `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `./target/release/assay check --all` all pass cleanly.
3. Open a PR describing the verification gap or failure mode your change addresses.
