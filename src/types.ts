export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type RiskGrade = "A" | "B" | "C" | "D" | "F";

export type SideEffectCategory =
  | "database"
  | "network"
  | "auth"
  | "filesystem"
  | "env-config"
  | "crypto-security"
  | "queue-events"
  | "schema-migration"
  | "money-billing"
  | "process-exec";

export type AssumptionCategory =
  | "nullability"
  | "error-handling"
  | "time-currency-locale"
  | "network-resilience"
  | "concurrency-state"
  | "security-trust"
  | "magic-fallback";

export interface DiffLine {
  type: "add" | "remove" | "context";
  content: string;
  oldLineNumber: number | null;
  newLineNumber: number | null;
}

export interface DiffHunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  header: string;
  lines: DiffLine[];
}

export interface DiffFile {
  path: string;
  oldPath: string | null;
  status: "added" | "modified" | "deleted" | "renamed";
  isBinary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
  addedLineNumbers: Set<number>;
  removedLineNumbers: Set<number>;
}

export interface InterfaceMemberInfo {
  name: string;
  type: string;
  optional: boolean;
}

export interface SymbolInfo {
  name: string;
  kind:
    | "function"
    | "class"
    | "interface"
    | "type"
    | "const"
    | "enum"
    | "method"
    | "route";
  exported: boolean;
  signature: string;
  params: ParamInfo[];
  interfaceMembers?: InterfaceMemberInfo[];
  returnType?: string;
  line: number;
  endLine: number;
  isAsync?: boolean;
}

export interface ParamInfo {
  name: string;
  type: string;
  optional: boolean;
  hasDefault: boolean;
}

export interface ImportInfo {
  specifier: string;
  resolvedPath: string | null;
  line: number;
  namedImports: string[];
  isTypeOnly: boolean;
}

export interface FileAnalysis {
  path: string;
  language: "typescript" | "javascript" | "python" | "go" | "rust" | "sql" | "other";
  imports: ImportInfo[];
  symbols: SymbolInfo[];
  sideEffects: SideEffectCategory[];
  isTestFile: boolean;
  isEntrypoint: boolean;
  lineCount: number;
}

export interface GuardrailViolation {
  ruleId: string;
  ruleName: string;
  ruleType: GuardrailRule["type"];
  severity: Severity;
  file: string;
  line: number;
  column?: number;
  message: string;
  snippet?: string;
  remediation?: string;
}

export interface AssumptionFinding {
  id: string;
  category: AssumptionCategory;
  severity: Severity;
  file: string;
  line: number;
  title: string;
  assumption: string;
  failureMode: string;
  snippet: string;
  source: "deterministic" | "llm";
}

export interface ApiBreakage {
  file: string;
  line: number;
  symbol: string;
  kind:
    | "removed-export"
    | "param-added-required"
    | "param-removed"
    | "param-type-changed"
    | "return-type-changed"
    | "signature-changed";
  severity: Severity;
  before: string;
  after: string;
  message: string;
}

export interface BlastRadiusNode {
  file: string;
  role: "changed" | "direct-dependent" | "transitive-dependent";
  depth: number;
  isEntrypoint: boolean;
  isTestFile: boolean;
  sideEffects: SideEffectCategory[];
}

export interface BlastRadiusEdge {
  from: string;
  to: string;
}

export interface CircularTestWarning {
  severity: Severity;
  kind:
    | "co-changed-without-baseline"
    | "deleted-assertions"
    | "skipped-tests"
    | "untested-production-change";
  file: string;
  message: string;
}

export interface BlastRadiusReport {
  changedFiles: string[];
  directDependents: string[];
  transitiveDependents: string[];
  impactedEntrypoints: string[];
  touchedSideEffects: Record<SideEffectCategory, string[]>;
  nodes: BlastRadiusNode[];
  edges: BlastRadiusEdge[];
  circularTestWarnings: CircularTestWarning[];
  totalAdditions: number;
  totalDeletions: number;
}

export interface Mutant {
  id: string;
  file: string;
  line: number;
  operator: string;
  description: string;
  original: string;
  mutated: string;
  startOffset: number;
  endOffset: number;
}

export interface MutantResult {
  mutant: Mutant;
  status: "killed" | "survived" | "timeout" | "error";
  durationMs: number;
  outputSnippet?: string;
}

export interface AdversarialProbe {
  file: string;
  symbol: string;
  category: string;
  description: string;
  suggestedTestCode: string;
  source: "deterministic" | "llm";
}

export interface MutationReport {
  testCommand: string;
  totalMutants: number;
  killed: number;
  survived: number;
  timedOut: number;
  errored: number;
  mutationScore: number; // 0..100
  results: MutantResult[];
  probes: AdversarialProbe[];
  targetedTestFiles?: string[];
  durationMs?: number;
  skippedReason?: string;
}

export interface SuppressionEntry {
  file: string;
  line: number;
  targetLine: number;
  ruleIds: string[]; // ["*"] or specific rule IDs
  reason: string;
  isNewInDiff: boolean;
  matchedCount: number;
}

export interface SpecMismatch {
  kind: "missing-requirement" | "unrequested-behavior" | "contradiction";
  severity: Severity;
  requirement: string;
  detail: string;
  file?: string;
  line?: number;
}

export interface SpecAuditReport {
  provider: string;
  model: string;
  specPath?: string;
  summary: string;
  mismatches: SpecMismatch[];
  assumptions: AssumptionFinding[];
  adversarialTests: AdversarialProbe[];
  error?: string;
}

export interface ComprehensionItem {
  id: string;
  priority: "must-verify" | "should-verify" | "context";
  category: string;
  question: string;
  evidence: string;
  file?: string;
  line?: number;
}

export interface AssaySummary {
  verdict: "PASS" | "WARN" | "BLOCK";
  grade: RiskGrade;
  score: number; // 0..100 (100 = highest confidence / lowest risk)
  blockingViolations: number;
  totalViolations: number;
  totalAssumptions: number;
  totalApiBreakages: number;
  suppressedCount?: number;
  blastRadiusFiles: number;
  mutationScore: number | null;
  comprehensionItemsCount: number;
}

export interface AssayReport {
  version: string;
  timestamp: string;
  repoRoot: string;
  target: string;
  summary: AssaySummary;
  diffFiles: Array<{
    path: string;
    status: DiffFile["status"];
    additions: number;
    deletions: number;
  }>;
  guardrails: GuardrailViolation[];
  assumptions: AssumptionFinding[];
  apiBreakages: ApiBreakage[];
  suppressions?: SuppressionEntry[];
  blastRadius: BlastRadiusReport;
  mutation?: MutationReport;
  specAudit?: SpecAuditReport;
  comprehensionChecklist: ComprehensionItem[];
}

// --- Configuration Schema (.assay.yml) ---

export interface BaseRule {
  id: string;
  name: string;
  description?: string;
  severity: Severity;
  enabled?: boolean;
  remediation?: string;
}

export interface BoundaryRule extends BaseRule {
  type: "boundary";
  from: string[]; // globs of source files
  disallow: string[]; // globs of disallowed target files or package names
  allow?: string[]; // optional exceptions
}

export interface RequirePatternRule extends BaseRule {
  type: "require-pattern";
  files: string[];
  exclude?: string[];
  when: string; // regex trigger (e.g., DB query or route definition)
  require: string; // regex that must also appear in scope
  scope?: "file" | "function" | "line";
}

export interface ForbidPatternRule extends BaseRule {
  type: "forbid-pattern";
  files: string[];
  exclude?: string[];
  pattern: string;
  ignoreComments?: boolean;
  multiline?: boolean;
}

export interface AstInvariantRule extends BaseRule {
  type: "ast-invariant";
  files?: string[];
  exclude?: string[];
  check:
    | "no-empty-catch"
    | "no-unchecked-env"
    | "no-broad-type-assertion"
    | "no-unbounded-loop"
    | "no-floating-fetch-without-timeout"
    | "no-console-in-prod";
}

export interface FilePolicyRule extends BaseRule {
  type: "file-policy";
  maxChangedLines?: number;
  maxChangedFiles?: number;
  requireTestCoChange?: {
    sourceGlobs: string[];
    testGlobs: string[];
  };
  sensitivePaths?: string[];
}

export interface ApiContractRule extends BaseRule {
  type: "api-contract";
  files: string[];
  exclude?: string[];
  allowReturnTypeChange?: boolean;
}

export type GuardrailRule =
  | BoundaryRule
  | RequirePatternRule
  | ForbidPatternRule
  | AstInvariantRule
  | FilePolicyRule
  | ApiContractRule;

export interface AssayConfig {
  version?: number;
  preset?: "recommended" | "strict" | "minimal";
  ignore?: string[];
  entrypoints?: string[];
  criticalPaths?: string[];
  testCommand?: string;
  failOn?: Severity;
  rules?: GuardrailRule[];
  mutation?: {
    maxMutants?: number;
    timeoutMs?: number;
    minScore?: number;
    concurrency?: number;
  };
  llm?: {
    provider?: "openai" | "anthropic" | "gemini" | "ollama" | "mock" | "none";
    model?: string;
    baseUrl?: string;
  };
}

export interface RunAssayOptions {
  cwd: string;
  baseRef?: string;
  staged?: boolean;
  allFiles?: boolean;
  files?: string[];
  configPath?: string;
  specPath?: string;
  runGuardrails?: boolean;
  runDiffAnalysis?: boolean;
  runRedteam?: boolean;
  testCommand?: string;
  maxMutants?: number;
  concurrency?: number;
  llmProvider?: "openai" | "anthropic" | "gemini" | "ollama" | "mock" | "none";
  llmModel?: string;
  failOn?: Severity;
}

export interface LLMMessage {
  role: "system" | "user";
  content: string;
}

export interface LLMProvider {
  readonly name: string;
  readonly model: string;
  complete(messages: LLMMessage[], opts?: { jsonMode?: boolean; temperature?: number }): Promise<string>;
}
