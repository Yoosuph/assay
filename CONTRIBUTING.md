# Contributing to Assay

Thank you for helping improve software verification for AI-era codebases!

## Development Setup

```bash
git clone https://github.com/assay-dev/assay.git
cd assay
npm install
npm run build
npm test
```

## Architecture Overview

- `src/core/diff-parser.ts` — Unified git diff parser with hunk/line tracking
- `src/core/ast-analyzer.ts` — TypeScript Compiler API AST + Python/Go structural parsers
- `src/core/blast-radius.ts` — Reverse-dependency graph, side-effect tags, and circular-test risk detection
- `src/core/api-contract.ts` — Base-ref vs. current exported symbol/signature breakage detector
- `src/core/guardrails.ts` — Declarative executable guardrail engine (`boundary`, `require-pattern`, `forbid-pattern`, `ast-invariant`, `file-policy`)
- `src/core/assumptions.ts` — Offline AST & heuristic implicit assumption detector
- `src/redteam/mutator.ts` — Diff-targeted AST mutant generator & isolated temp-sandbox test runner
- `src/redteam/probe-generator.ts` — Deterministic boundary & malformed-input test scaffold generator
- `src/llm/` — Zero-dependency `fetch` adapters (`openai`, `anthropic`, `gemini`, `ollama`, `mock`) and spec auditor
- `src/reporters/` — Terminal, Markdown PR, SARIF v2.1.0, and self-contained interactive HTML reporters

## Guiding Principles

1. **Deterministic first, LLM second.** Every core capability must work 100% offline with concrete evidence (AST findings, dependency edges, API diffs, survived mutants) before adding probabilistic LLM layers.
2. **Never corrupt the user's workspace.** Mutation testing and sandboxing must always run in isolated temporary copies and clean up unconditionally.
3. **Minimal dependencies.** Keep install size tiny and avoid native C++ build dependencies so `npx assay-verify` works everywhere.
4. **High signal, low noise.** Prefer fewer, undeniably actionable findings over noisy style nitpicks.

## Submitting Pull Requests

1. Create a feature branch and add unit tests in `tests/`.
2. Run `npm run typecheck`, `npm run build`, `npm test`, and `npm run assay:self`.
3. Open a PR with a clear description of the failure mode your change addresses.
