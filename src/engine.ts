import fs from "node:fs";
import path from "node:path";
import type {
  ApiBreakage,
  AssayReport,
  AssumptionFinding,
  DiffFile,
  GuardrailViolation,
  MutationReport,
  RunAssayOptions,
  SpecAuditReport,
} from "./types.js";
import { loadConfig } from "./config/loader.js";
import { analyzeRepositoryFiles } from "./core/ast-analyzer.js";
import { detectApiBreakages } from "./core/api-contract.js";
import { detectAssumptions } from "./core/assumptions.js";
import { computeBlastRadius } from "./core/blast-radius.js";
import { buildComprehensionChecklist, computeSummary } from "./core/comprehension.js";
import { parseUnifiedDiff } from "./core/diff-parser.js";
import { evaluateGuardrails } from "./core/guardrails.js";
import { applySuppressions, collectFileSuppressions } from "./core/suppressions.js";
import { createLLMProvider } from "./llm/provider.js";
import { runSpecAudit } from "./llm/spec-auditor.js";
import { runMutationTesting } from "./redteam/mutator.js";
import { generateDeterministicProbes } from "./redteam/probe-generator.js";
import { findRepoRoot, getGitDiff, synthesizeAddedFileDiff, walkProjectFiles } from "./utils/git.js";
import { matchAnyGlob, normalizePath } from "./utils/glob.js";

export const ASSAY_VERSION = "0.2.0";

export async function runAssay(options: RunAssayOptions): Promise<AssayReport> {
  const repoRoot = findRepoRoot(options.cwd);
  const { config, effectiveRules } = loadConfig(repoRoot, options.configPath);

  const ignorePatterns = config.ignore ?? [];
  const allRepoFiles = walkProjectFiles(repoRoot, ignorePatterns).filter(
    (f) => ignorePatterns.length === 0 || !matchAnyGlob(f, ignorePatterns)
  );
  const allFilesSet = new Set(allRepoFiles);

  // Determine diff and target scope
  let diffText = "";
  let diffFiles: DiffFile[] = [];
  let targetLabel = "";
  let resolvedBaseRef: string | null = null;
  let targetFiles: string[] = [];
  let scopeToDiffLines = true;

  if (options.allFiles) {
    targetLabel = "entire repository";
    targetFiles = allRepoFiles;
    scopeToDiffLines = false;
  } else if (options.files && options.files.length > 0) {
    targetFiles = options.files
      .map((f) => normalizePath(path.isAbsolute(f) ? path.relative(repoRoot, f) : f))
      .filter((f) => fs.existsSync(path.join(repoRoot, f)));
    targetLabel = `files (${targetFiles.length})`;
    scopeToDiffLines = false;
    diffText = targetFiles.map((f) => synthesizeAddedFileDiff(repoRoot, f)).join("\n");
    diffFiles = parseUnifiedDiff(diffText);
  } else {
    const gitRes = getGitDiff(repoRoot, {
      baseRef: options.baseRef,
      staged: options.staged,
    });
    diffText = gitRes.diffText;
    targetLabel = gitRes.targetLabel;
    resolvedBaseRef = gitRes.resolvedBaseRef;
    diffFiles = parseUnifiedDiff(diffText).filter(
      (df) => !df.isBinary && (ignorePatterns.length === 0 || !matchAnyGlob(df.path, ignorePatterns))
    );
    targetFiles = diffFiles.filter((d) => d.status !== "deleted").map((d) => d.path);
  }

  // Whole-repo static analysis for dependency graph, boundaries, path aliases, and symbols
  const repoAnalyses = analyzeRepositoryFiles(repoRoot, allRepoFiles);

  const runGuardrailsFlag = options.runGuardrails !== false;
  const runDiffFlag = options.runDiffAnalysis !== false;
  const runRedteamFlag = Boolean(options.runRedteam);

  // 1. Blast Radius & Side Effects
  const effectiveDiffForBlast: DiffFile[] =
    diffFiles.length > 0
      ? diffFiles
      : targetFiles.map((f) => ({
          path: f,
          oldPath: null,
          status: "modified" as const,
          isBinary: false,
          additions: 0,
          deletions: 0,
          hunks: [],
          addedLineNumbers: new Set<number>(),
          removedLineNumbers: new Set<number>(),
        }));

  const blastRadius = computeBlastRadius(effectiveDiffForBlast, repoAnalyses, {
    entrypoints: config.entrypoints,
  });

  // 2. Executable Guardrails
  let rawGuardrails: GuardrailViolation[] = [];
  if (runGuardrailsFlag) {
    rawGuardrails = evaluateGuardrails({
      repoRoot,
      rules: effectiveRules,
      targetFiles,
      diffFiles,
      repoAnalyses,
      scopeToDiffLines,
    });
  }

  // 3. Breaking API Contract Detection
  let apiBreakages: ApiBreakage[] = [];
  if (runDiffFlag || runGuardrailsFlag) {
    const apiRule = effectiveRules.find((r) => r.type === "api-contract");
    const allowReturnTypeChange =
      apiRule && apiRule.type === "api-contract" ? apiRule.allowReturnTypeChange : false;
    apiBreakages = detectApiBreakages(repoRoot, diffFiles, resolvedBaseRef, allFilesSet, {
      allowReturnTypeChange,
    });
  }

  // 4. Deterministic Implicit Assumptions
  let rawAssumptions: AssumptionFinding[] = [];
  if (runDiffFlag) {
    rawAssumptions = detectAssumptions({
      repoRoot,
      targetFiles,
      diffFiles,
      scopeToDiffLines,
    });
  }

  // 4b. Apply inline `assay-ignore` suppressions (with diff audit trail for Comprehension Gate)
  const collectedSuppressions = collectFileSuppressions(repoRoot, targetFiles, diffFiles);
  const suppressionResult = applySuppressions({
    guardrails: rawGuardrails,
    assumptions: rawAssumptions,
    suppressions: collectedSuppressions,
  });
  const guardrails = suppressionResult.guardrails;
  let assumptions = suppressionResult.assumptions;
  const suppressions = suppressionResult.suppressions;

  // 5. Hybrid LLM Spec Alignment & Semantic Assumption Audit (optional)
  let specAudit: SpecAuditReport | undefined;
  const providerChoice = options.llmProvider ?? config.llm?.provider ?? "none";
  if (providerChoice !== "none") {
    const provider = createLLMProvider({
      provider: providerChoice,
      model: options.llmModel ?? config.llm?.model,
      baseUrl: config.llm?.baseUrl,
    });
    if (provider) {
      const normalizedSpec = options.specPath ? normalizePath(options.specPath) : null;
      const codeTargetFiles = targetFiles.filter(
        (f) =>
          f !== normalizedSpec &&
          /\.[cm]?[jt]sx?$|\.py$|\.go$|\.rs$|\.java$|\.sql$/.test(f)
      );
      const auditDiffText =
        diffText.trim() ||
        codeTargetFiles
          .slice(0, 12)
          .map((f) => synthesizeAddedFileDiff(repoRoot, f))
          .join("\n");
      specAudit = await runSpecAudit({
        provider,
        repoRoot,
        diffText: auditDiffText,
        specPath: options.specPath,
      });
      if (specAudit.assumptions.length > 0) {
        assumptions = [...assumptions, ...specAudit.assumptions];
      }
    }
  }

  // 6. Adversarial Mutation Testing & Boundary Probes (optional or `assay redteam`)
  let mutation: MutationReport | undefined;
  if (runRedteamFlag) {
    const mutReport = await runMutationTesting({
      repoRoot,
      diffFiles,
      targetFiles,
      repoAnalyses,
      testCommand: options.testCommand ?? config.testCommand,
      maxMutants: options.maxMutants ?? config.mutation?.maxMutants ?? 20,
      timeoutMs: config.mutation?.timeoutMs ?? 15000,
      concurrency: options.concurrency ?? config.mutation?.concurrency,
      scopeToDiffLines,
    });
    const deterministicProbes = generateDeterministicProbes(targetFiles, repoAnalyses);
    const llmProbes = specAudit?.adversarialTests ?? [];
    mutReport.probes = [...deterministicProbes, ...llmProbes];
    mutation = mutReport;
  }

  // 7. Comprehension Gate Checklist & Risk Score
  const comprehensionChecklist = buildComprehensionChecklist({
    guardrails,
    assumptions,
    apiBreakages,
    suppressions,
    blastRadius,
    mutation,
    specAudit,
  });

  const failOn = options.failOn ?? config.failOn ?? "high";
  const summary = computeSummary({
    guardrails,
    assumptions,
    apiBreakages,
    suppressedCount: suppressionResult.suppressedCount,
    blastRadius,
    mutation,
    specAudit,
    comprehensionChecklist,
    failOn,
    minMutationScore: runRedteamFlag ? config.mutation?.minScore : undefined,
  });

  return {
    version: ASSAY_VERSION,
    timestamp: new Date().toISOString(),
    repoRoot,
    target: targetLabel,
    summary,
    diffFiles: diffFiles.map((d) => ({
      path: d.path,
      status: d.status,
      additions: d.additions,
      deletions: d.deletions,
    })),
    guardrails,
    assumptions,
    apiBreakages,
    suppressions,
    blastRadius,
    mutation,
    specAudit,
    comprehensionChecklist,
  };
}
