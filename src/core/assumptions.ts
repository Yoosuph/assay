import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { AssumptionFinding, DiffFile } from "../types.js";
import { normalizePath } from "../utils/glob.js";
import { isTestFilePath, parseTsSourceFile } from "./ast-analyzer.js";

/**
 * Deterministically extracts implicit assumptions baked into changed code.
 * Works 100% offline using AST traversal + contextual line checks so humans can
 * spot silent behavioral assumptions that AI-generated code typically hides.
 */
export function detectAssumptions(opts: {
  repoRoot: string;
  targetFiles: string[];
  diffFiles: DiffFile[];
  scopeToDiffLines: boolean;
}): AssumptionFinding[] {
  const { repoRoot, targetFiles, diffFiles, scopeToDiffLines } = opts;

  const diffLineMap = new Map<string, Set<number>>();
  if (scopeToDiffLines) {
    for (const df of diffFiles) {
      diffLineMap.set(normalizePath(df.path), df.addedLineNumbers);
    }
  }

  const findings: AssumptionFinding[] = [];
  let counter = 0;

  const add = (
    item: Omit<AssumptionFinding, "id" | "source">,
    allowedLines?: Set<number>
  ) => {
    if (allowedLines && allowedLines.size > 0 && !allowedLines.has(item.line)) return;
    counter += 1;
    findings.push({
      id: `ASM-${String(counter).padStart(3, "0")}`,
      source: "deterministic",
      ...item,
    });
  };

  for (const rawRel of targetFiles) {
    const rel = normalizePath(rawRel);
    if (isTestFilePath(rel)) continue;
    if (!/\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$/.test(rel)) continue;

    let content: string;
    try {
      content = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    const allowedLines = scopeToDiffLines ? diffLineMap.get(rel) : undefined;
    const snippetAt = (ln: number) => (lines[ln - 1] ?? "").trim().slice(0, 140);

    // 1. Deep TypeScript/JavaScript AST Assumption Analysis
    if (/\.[cm]?[jt]sx?$/.test(rel)) {
      const sf = parseTsSourceFile(rel, content);
      const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;

      const isProvablyGuardedNonNull = (nonNullNode: ts.NonNullExpression): boolean => {
        const inner = nonNullNode.expression;
        const innerText = inner.getText(sf);

        // Never suppress process.env or risky lookup calls (.find()!, .get()!, .pop()!, .shift()!)
        if (
          innerText.includes("process.env") ||
          /\.(?:find|get|pop|shift|at)\s*\([^)]*\)$/.test(innerText)
        ) {
          return false;
        }

        if (ts.isElementAccessExpression(inner)) {
          const arrText = inner.expression.getText(sf);
          const idxNode = inner.argumentExpression;
          const idxText = idxNode.getText(sf);

          // `str.split(...)[0]!` always has at least 1 element in JS
          if (idxText === "0" && /\.split\s*\(/.test(arrText)) {
            return true;
          }

          // Walk up AST within current function to check loop bounds, ternaries, if-guards, and early-return guards
          let cur: ts.Node | undefined = nonNullNode.parent;
          while (cur) {
            if (
              ts.isForStatement(cur) ||
              ts.isWhileStatement(cur)
            ) {
              const condText = (ts.isForStatement(cur) ? cur.condition : cur.expression)?.getText(sf) ?? "";
              if (
                ts.isIdentifier(idxNode) &&
                (condText.includes(`${idxText} < ${arrText}.length`) ||
                  condText.includes(`${idxText} <= ${arrText}.length - 1`) ||
                  condText.includes("lo <= hi"))
              ) {
                return true;
              }
            }

            if (ts.isForOfStatement(cur) || ts.isForInStatement(cur)) {
              // Element access inside bounded iteration
            }

            if (ts.isConditionalExpression(cur) && cur.whenTrue.pos <= nonNullNode.pos && nonNullNode.end <= cur.whenTrue.end) {
              const condText = cur.condition.getText(sf);
              if (condText.includes(arrText)) return true;
            }

            if (ts.isIfStatement(cur) && cur.thenStatement.pos <= nonNullNode.pos && nonNullNode.end <= cur.thenStatement.end) {
              const condText = cur.expression.getText(sf);
              if (
                condText === arrText ||
                condText.includes(`${arrText} &&`) ||
                condText.includes(`&& ${arrText}`) ||
                condText.includes(`${arrText}.length >`) ||
                condText.includes(`${arrText}.length >=`) ||
                condText.includes(`${arrText}.length !== 0`)
              ) {
                return true;
              }
            }

            if (ts.isBlock(cur) && ts.isNumericLiteral(idxNode)) {
              for (const stmt of cur.statements) {
                if (stmt.pos >= nonNullNode.pos) break;
                if (ts.isIfStatement(stmt)) {
                  const condText = stmt.expression.getText(sf);
                  const thenText = stmt.thenStatement.getText(sf);
                  const exits = /\b(?:return|continue|break|throw)\b/.test(thenText);
                  if (
                    exits &&
                    (condText.includes(`!${arrText}`) ||
                      condText.includes(`${arrText}.length === 0`) ||
                      condText.includes(`${arrText}.length <`))
                  ) {
                    return true;
                  }
                }
              }
            }

            // Don't cross function boundaries for index bounds
            if (ts.isFunctionLike(cur)) break;
            cur = cur.parent;
          }
          return false;
        }

        // Property access narrowed before a closure (e.g. `if (rule.foo) { arr.filter(() => rule.foo!.bar) }`)
        if (ts.isPropertyAccessExpression(inner) || ts.isIdentifier(inner)) {
          let cur: ts.Node | undefined = nonNullNode.parent;
          while (cur) {
            if (
              ts.isIfStatement(cur) &&
              cur.thenStatement.pos <= nonNullNode.pos &&
              nonNullNode.end <= cur.thenStatement.end
            ) {
              const condText = cur.expression.getText(sf);
              if (condText === innerText || condText.startsWith(`${innerText} &&`)) {
                return true;
              }
            }
            cur = cur.parent;
          }
        }

        return false;
      };

      const visit = (node: ts.Node): void => {
        // A. Non-null assertions (foo!.bar)
        if (ts.isNonNullExpression(node) && !isProvablyGuardedNonNull(node)) {
          const ln = lineOf(node);
          const exprText = node.expression.getText(sf);
          const isHighRisk =
            exprText.includes("process.env") ||
            /\.(?:find|get)\s*\(/.test(exprText);
          add(
            {
              category: "nullability",
              severity: isHighRisk ? "high" : "medium",
              file: rel,
              line: ln,
              title: "Non-null assertion assumes value is always present",
              assumption: `Assumes \`${exprText}\` can never be \`null\` or \`undefined\` at runtime.`,
              failureMode: "Throws an unhandled TypeError or corrupts downstream logic if missing in production.",
              snippet: snippetAt(ln),
            },
            allowedLines
          );
        }

        // B. Catch blocks returning silent defaults (catch { return null / [] / {} / false })
        if (ts.isCatchClause(node)) {
          const ln = lineOf(node);
          const stmts = node.block.statements;
          const bodyText = node.block.getText(sf);
          const hasThrow = /\bthrow\b/.test(bodyText);
          const hasLog = /\b(?:logger|log|console\.(?:error|warn)|sentry|captureException|reportError)\b/i.test(
            bodyText
          );
          if (stmts.length > 0 && !hasThrow && !hasLog) {
            const firstStmt = stmts[0]!;
            if (ts.isReturnStatement(firstStmt)) {
              const retVal = firstStmt.expression?.getText(sf) ?? "undefined";
              add(
                {
                  category: "error-handling",
                  severity: "high",
                  file: rel,
                  line: ln,
                  title: "Silent fallback on error hides failure cause",
                  assumption: `Assumes any thrown exception can be safely treated as \`${retVal}\` without logging or alerting.`,
                  failureMode: "Distinguishing transient outages, auth errors, or corrupt input from a legitimate empty/fallback result becomes impossible.",
                  snippet: snippetAt(ln),
                },
                allowedLines
              );
            }
          }
        }

        // C. Unchecked JSON.parse without try/catch in enclosing function
        if (
          ts.isCallExpression(node) &&
          node.expression.getText(sf) === "JSON.parse"
        ) {
          let cur: ts.Node | undefined = node.parent;
          let insideTry = false;
          while (cur) {
            if (ts.isTryStatement(cur)) {
              insideTry = true;
              break;
            }
            if (ts.isFunctionLike(cur)) break;
            cur = cur.parent;
          }
          if (!insideTry) {
            const ln = lineOf(node);
            add(
              {
                category: "error-handling",
                severity: "medium",
                file: rel,
                line: ln,
                title: "Unguarded JSON.parse assumes well-formed input",
                assumption: "Assumes the input string is always valid JSON and never truncated, HTML, or empty.",
                failureMode: "Uncaught SyntaxError crashes the handler or worker on malformed payloads.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        // D. Floating-point arithmetic on money/price/amount/balance variables
        if (
          ts.isBinaryExpression(node) &&
          [
            ts.SyntaxKind.AsteriskToken,
            ts.SyntaxKind.SlashToken,
            ts.SyntaxKind.PlusToken,
            ts.SyntaxKind.MinusToken,
          ].includes(node.operatorToken.kind)
        ) {
          const exprText = node.getText(sf);
          const moneyIdent = /\b(?:price|amount|balance|total|fee|tax|subtotal|discount|rate|usd|eur|currency|cost|payout)\b/i;
          const floatLiteral = /\b\d+\.\d+\b/;
          if (moneyIdent.test(exprText) && floatLiteral.test(exprText) && !/cents|minorUnits|BigInt|Decimal/i.test(exprText)) {
            const ln = lineOf(node);
            add(
              {
                category: "time-currency-locale",
                severity: "high",
                file: rel,
                line: ln,
                title: "IEEE-754 floating-point math used on monetary value",
                assumption: "Assumes binary floating-point arithmetic is exact enough for financial calculations.",
                failureMode: "Accumulates penny rounding drift (e.g., `0.1 + 0.2 = 0.30000000000000004`), causing ledger mismatches and failed reconciliation.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        // E. Unbounded Promise.all over dynamic array
        if (
          ts.isCallExpression(node) &&
          node.expression.getText(sf) === "Promise.all" &&
          node.arguments.length === 1
        ) {
          const argTxt = node.arguments[0]!.getText(sf);
          if (/\.map\s*\(/.test(argTxt)) {
            const ln = lineOf(node);
            add(
              {
                category: "concurrency-state",
                severity: "medium",
                file: rel,
                line: ln,
                title: "Unbounded Promise.all fan-out",
                assumption: "Assumes the input collection stays small and downstream APIs/DB pools won't be saturated.",
                failureMode: "Spikes connection pools, hits rate limits (HTTP 429), or fails the entire batch if a single item rejects.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        // F. Date parsing without explicit timezone / locale-dependent Date methods
        if (
          ts.isNewExpression(node) &&
          node.expression.getText(sf) === "Date" &&
          node.arguments &&
          node.arguments.length === 1
        ) {
          const arg = node.arguments[0]!;
          if (ts.isStringLiteral(arg) && !/[Z+-]\d{2}:?\d{2}$/.test(arg.text) && /\d{4}-\d{2}-\d{2}/.test(arg.text)) {
            const ln = lineOf(node);
            add(
              {
                category: "time-currency-locale",
                severity: "medium",
                file: rel,
                line: ln,
                title: "Date string parsed without explicit timezone",
                assumption: `Assumes local server timezone matches intended timezone for \`${arg.text}\`.`,
                failureMode: "Off-by-one-day bugs across UTC vs. local timezones and DST transitions.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        // G. Module-level mutable state (let / new Map / new Set at top level)
        if (
          ts.isVariableStatement(node) &&
          ts.isSourceFile(node.parent)
        ) {
          const isLet = (node.declarationList.flags & ts.NodeFlags.Let) !== 0;
          for (const decl of node.declarationList.declarations) {
            const initText = decl.initializer?.getText(sf) ?? "";
            const isMutableCollection = /^new\s+(?:Map|Set)\s*\(|^\[\s*\]$/.test(initText.trim());
            const name = decl.name.getText(sf);
            const isUpperConst = !isLet && /^[A-Z][A-Z0-9_]+$/.test(name);
            if (!isUpperConst && (isLet || isMutableCollection) && !/cache|regex|pattern|default|config|const/i.test(name)) {
              const ln = lineOf(node);
              add(
                {
                  category: "concurrency-state",
                  severity: "medium",
                  file: rel,
                  line: ln,
                  title: `Module-level mutable state (\`${name}\`)`,
                  assumption: "Assumes single-process, non-reentrant execution without horizontal scaling or serverless cold restarts.",
                  failureMode: "Causes cross-request data leaks, race conditions, or lost state across multiple instances.",
                  snippet: snippetAt(ln),
                },
                allowedLines
              );
            }
          }
        }

        // H. Hardcoded fallback secret / currency / role defaults via || or ??
        if (
          ts.isBinaryExpression(node) &&
          (node.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
            node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
        ) {
          const left = node.left.getText(sf);
          const right = node.right.getText(sf);
          const ln = lineOf(node);

          if (/currency/i.test(left) && /^['"](?:USD|EUR|GBP)['"]$/.test(right.trim())) {
            add(
              {
                category: "time-currency-locale",
                severity: "medium",
                file: rel,
                line: ln,
                title: `Silently defaults missing currency to ${right.trim()}`,
                assumption: `Assumes any record missing a currency should be billed/treated as ${right.trim()}.`,
                failureMode: "Silently charges or displays wrong currency for international users instead of rejecting invalid input.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }

          if (/(?:role|permission|tenant|orgId|org_id)/i.test(left) && /^['"][^'"]+['"]$/.test(right.trim())) {
            add(
              {
                category: "security-trust",
                severity: "high",
                file: rel,
                line: ln,
                title: `Hardcoded fallback for identity/authorization field (\`${left}\`)`,
                assumption: `Assumes defaulting \`${left}\` to ${right.trim()} is safe when absent.`,
                failureMode: "Can grant unintended tenant/role access or mix customer data under a default tenant.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        // I. Math.random() used near token/id/secret/nonce/session
        if (
          ts.isCallExpression(node) &&
          node.expression.getText(sf) === "Math.random"
        ) {
          const ln = lineOf(node);
          const contextWindow = lines.slice(Math.max(0, ln - 3), Math.min(lines.length, ln + 2)).join(" ");
          if (/\b(?:token|secret|id|key|nonce|session|otp|code|password|reset)\b/i.test(contextWindow)) {
            add(
              {
                category: "security-trust",
                severity: "high",
                file: rel,
                line: ln,
                title: "Non-cryptographic Math.random() used in security-sensitive context",
                assumption: "Assumes Math.random() output is unpredictable and collision-free.",
                failureMode: "PRNG state is predictable; attackers can forge tokens/IDs. Use `crypto.randomUUID()` or `crypto.randomBytes()`.",
                snippet: snippetAt(ln),
              },
              allowedLines
            );
          }
        }

        ts.forEachChild(node, visit);
      };

      visit(sf);
    }

    // 2. Cross-language line-level silent assumption detectors
    for (let i = 0; i < lines.length; i++) {
      const ln = i + 1;
      if (allowedLines && allowedLines.size > 0 && !allowedLines.has(ln)) continue;
      const line = lines[i]!;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;

      // Wildcard CORS
      if (/(?:Access-Control-Allow-Origin['"]?\s*[:=,]?\s*['"]\*['"]|origin\s*:\s*(?:['"]\*['"]|true))/.test(trimmed)) {
        add({
          category: "security-trust",
          severity: "high",
          file: rel,
          line: ln,
          title: "Wildcard CORS allows any origin",
          assumption: "Assumes this endpoint exposes no sensitive or credentialed data to arbitrary third-party websites.",
          failureMode: "Allows malicious sites to read responses or abuse browser sessions if credentials are enabled.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Silent truncation via .slice(0, N) or LIMIT magic number
      if (/\.slice\s*\(\s*0\s*,\s*(?:10|20|50|100|500|1000)\s*\)/.test(trimmed)) {
        add({
          category: "magic-fallback",
          severity: "low",
          file: rel,
          line: ln,
          title: "Hardcoded slice silently truncates data",
          assumption: "Assumes results beyond the hardcoded slice cap can be silently dropped without pagination or signaling.",
          failureMode: "Users or downstream jobs silently miss records once dataset grows past the magic limit.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Python bare except / except Exception: pass
      if (rel.endsWith(".py") && /^\s*except(?:\s+Exception)?\s*:\s*(?:pass|return\s+None)\b/.test(line)) {
        add({
          category: "error-handling",
          severity: "high",
          file: rel,
          line: ln,
          title: "Broad Python exception handler silently ignores errors",
          assumption: "Assumes all exceptions in this block are benign and can be ignored.",
          failureMode: "Hides bugs, database outages, and interrupted signals silently.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Unbounded HTTP client call in Python without timeout=
      if (rel.endsWith(".py") && /\brequests\.(?:get|post|put|patch|delete)\s*\(/.test(line) && !/timeout\s*=/.test(line)) {
        add({
          category: "network-resilience",
          severity: "medium",
          file: rel,
          line: ln,
          title: "Python requests call without timeout",
          assumption: "Assumes remote endpoint always responds promptly.",
          failureMode: "Worker thread can hang forever on TCP stall.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Rust .unwrap() in production code assumes Option/Result can never fail
      if (rel.endsWith(".rs") && /\.unwrap\s*\(\s*\)/.test(trimmed)) {
        add({
          category: "error-handling",
          severity: "high",
          file: rel,
          line: ln,
          title: "Rust `.unwrap()` assumes Option/Result is always Some/Ok",
          assumption: "Assumes this operation can never return None or Err at runtime.",
          failureMode: "Panics and crashes the thread or service instead of propagating a structured error via `?`.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Rust unsafe block
      if (rel.endsWith(".rs") && /\bunsafe\s*\{/.test(trimmed)) {
        add({
          category: "security-trust",
          severity: "high",
          file: rel,
          line: ln,
          title: "Rust `unsafe` block bypasses compiler memory safety",
          assumption: "Assumes manual memory/aliasing invariants hold for every caller and input.",
          failureMode: "Undefined behavior, memory corruption, or security vulnerabilities if invariants are violated.",
          snippet: trimmed.slice(0, 140),
        });
      }

      // Go silently discarded error (`_ = foo()` or `val, _ := ...`)
      if (rel.endsWith(".go") && /,\s*_\s*:?=\s*\w+/.test(trimmed)) {
        add({
          category: "error-handling",
          severity: "medium",
          file: rel,
          line: ln,
          title: "Go blank identifier `_` discards returned value/error",
          assumption: "Assumes the discarded return value or error cannot fail in a meaningful way.",
          failureMode: "Silently proceeds with zero-value data after an I/O, parsing, or authorization error.",
          snippet: trimmed.slice(0, 140),
        });
      }
    }
  }

  // Deduplicate by file+line+title
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.file}|${f.line}|${f.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
