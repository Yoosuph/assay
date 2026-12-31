use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }

    pub fn meets_threshold(self, threshold: Severity) -> bool {
        self.rank() >= threshold.rank()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn penalty(self) -> i32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 14,
            Severity::Medium => 6,
            Severity::Low => 2,
            Severity::Info => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskGrade {
    A,
    B,
    C,
    D,
    F,
}

impl RiskGrade {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskGrade::A => "A",
            RiskGrade::B => "B",
            RiskGrade::C => "C",
            RiskGrade::D => "D",
            RiskGrade::F => "F",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SideEffectCategory {
    Database,
    Network,
    Auth,
    Filesystem,
    EnvConfig,
    CryptoSecurity,
    QueueEvents,
    SchemaMigration,
    MoneyBilling,
    ProcessExec,
}

impl SideEffectCategory {
    pub const ALL: [SideEffectCategory; 10] = [
        SideEffectCategory::Database,
        SideEffectCategory::Network,
        SideEffectCategory::Auth,
        SideEffectCategory::Filesystem,
        SideEffectCategory::EnvConfig,
        SideEffectCategory::CryptoSecurity,
        SideEffectCategory::QueueEvents,
        SideEffectCategory::SchemaMigration,
        SideEffectCategory::MoneyBilling,
        SideEffectCategory::ProcessExec,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SideEffectCategory::Database => "database",
            SideEffectCategory::Network => "network",
            SideEffectCategory::Auth => "auth",
            SideEffectCategory::Filesystem => "filesystem",
            SideEffectCategory::EnvConfig => "env-config",
            SideEffectCategory::CryptoSecurity => "crypto-security",
            SideEffectCategory::QueueEvents => "queue-events",
            SideEffectCategory::SchemaMigration => "schema-migration",
            SideEffectCategory::MoneyBilling => "money-billing",
            SideEffectCategory::ProcessExec => "process-exec",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssumptionCategory {
    Nullability,
    ErrorHandling,
    TimeCurrencyLocale,
    NetworkResilience,
    ConcurrencyState,
    SecurityTrust,
    MagicFallback,
}

impl AssumptionCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            AssumptionCategory::Nullability => "nullability",
            AssumptionCategory::ErrorHandling => "error-handling",
            AssumptionCategory::TimeCurrencyLocale => "time-currency-locale",
            AssumptionCategory::NetworkResilience => "network-resilience",
            AssumptionCategory::ConcurrencyState => "concurrency-state",
            AssumptionCategory::SecurityTrust => "security-trust",
            AssumptionCategory::MagicFallback => "magic-fallback",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffLineType {
    Add,
    Remove,
    Context,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffLine {
    #[serde(rename = "type")]
    pub line_type: DiffLineType,
    pub content: String,
    pub old_line_number: Option<usize>,
    pub new_line_number: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub header: String,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone)]
pub struct DiffFile {
    pub path: String,
    pub old_path: Option<String>,
    pub status: FileStatus,
    pub is_binary: bool,
    pub additions: usize,
    pub deletions: usize,
    pub hunks: Vec<DiffHunk>,
    pub added_line_numbers: BTreeSet<usize>,
    pub removed_line_numbers: BTreeSet<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffFileSummary {
    pub path: String,
    pub status: FileStatus,
    pub additions: usize,
    pub deletions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParamInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: String,
    pub optional: bool,
    pub has_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceMemberInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub member_type: String,
    pub optional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolInfo {
    pub name: String,
    pub kind: String, // function | class | interface | type | const | enum | method | route
    pub exported: bool,
    pub signature: String,
    pub params: Vec<ParamInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_members: Option<Vec<InterfaceMemberInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    pub line: usize,
    pub end_line: usize,
    #[serde(default)]
    pub is_async: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportInfo {
    pub specifier: String,
    pub resolved_path: Option<String>,
    pub line: usize,
    pub named_imports: Vec<String>,
    pub is_type_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Typescript,
    Javascript,
    Python,
    Go,
    Rust,
    Sql,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAnalysis {
    pub path: String,
    pub language: Language,
    pub imports: Vec<ImportInfo>,
    pub symbols: Vec<SymbolInfo>,
    pub side_effects: Vec<SideEffectCategory>,
    pub is_test_file: bool,
    pub is_entrypoint: bool,
    pub line_count: usize,
}

#[derive(Debug, Clone)]
pub struct FunctionSpan {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub text: String,
    pub exported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardrailViolation {
    pub rule_id: String,
    pub rule_name: String,
    pub rule_type: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssumptionFinding {
    pub id: String,
    pub category: AssumptionCategory,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub title: String,
    pub assumption: String,
    pub failure_mode: String,
    pub snippet: String,
    pub source: String, // "deterministic" | "llm"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiBreakage {
    pub file: String,
    pub line: usize,
    pub symbol: String,
    pub kind: String,
    pub severity: Severity,
    pub before: String,
    pub after: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusNode {
    pub file: String,
    pub role: String, // changed | direct-dependent | transitive-dependent
    pub depth: usize,
    pub is_entrypoint: bool,
    pub is_test_file: bool,
    pub side_effects: Vec<SideEffectCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusEdge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircularTestWarning {
    pub severity: Severity,
    pub kind: String,
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlastRadiusReport {
    pub changed_files: Vec<String>,
    pub direct_dependents: Vec<String>,
    pub transitive_dependents: Vec<String>,
    pub impacted_entrypoints: Vec<String>,
    pub touched_side_effects: BTreeMap<String, Vec<String>>,
    pub nodes: Vec<BlastRadiusNode>,
    pub edges: Vec<BlastRadiusEdge>,
    pub circular_test_warnings: Vec<CircularTestWarning>,
    pub total_additions: usize,
    pub total_deletions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mutant {
    pub id: String,
    pub file: String,
    pub line: usize,
    pub operator: String,
    pub description: String,
    pub original: String,
    pub mutated: String,
    pub start_offset: usize,
    pub end_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutantResult {
    pub mutant: Mutant,
    pub status: String, // killed | survived | timeout | error
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdversarialProbe {
    pub file: String,
    pub symbol: String,
    pub category: String,
    pub description: String,
    pub suggested_test_code: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationReport {
    pub test_command: String,
    pub total_mutants: usize,
    pub killed: usize,
    pub survived: usize,
    pub timed_out: usize,
    pub errored: usize,
    pub mutation_score: u32,
    pub results: Vec<MutantResult>,
    pub probes: Vec<AdversarialProbe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_test_files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuppressionEntry {
    pub file: String,
    pub line: usize,
    pub target_line: usize,
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub is_new_in_diff: bool,
    pub matched_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpecMismatch {
    pub kind: String,
    pub severity: Severity,
    pub requirement: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpecAuditReport {
    pub provider: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_path: Option<String>,
    pub summary: String,
    pub mismatches: Vec<SpecMismatch>,
    pub assumptions: Vec<AssumptionFinding>,
    pub adversarial_tests: Vec<AdversarialProbe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComprehensionItem {
    pub id: String,
    pub priority: String, // must-verify | should-verify | context
    pub category: String,
    pub question: String,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssaySummary {
    pub verdict: String, // PASS | WARN | BLOCK
    pub grade: RiskGrade,
    pub score: i32,
    pub blocking_violations: usize,
    pub total_violations: usize,
    pub total_assumptions: usize,
    pub total_api_breakages: usize,
    pub suppressed_count: usize,
    pub blast_radius_files: usize,
    pub mutation_score: Option<u32>,
    pub comprehension_items_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssayReport {
    pub version: String,
    pub timestamp: String,
    pub repo_root: String,
    pub target: String,
    pub summary: AssaySummary,
    pub diff_files: Vec<DiffFileSummary>,
    pub guardrails: Vec<GuardrailViolation>,
    pub assumptions: Vec<AssumptionFinding>,
    pub api_breakages: Vec<ApiBreakage>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub suppressions: Vec<SuppressionEntry>,
    pub blast_radius: BlastRadiusReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutation: Option<MutationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_audit: Option<SpecAuditReport>,
    pub comprehension_checklist: Vec<ComprehensionItem>,
}

// --- Configuration Schema (.assay.yml) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequireTestCoChange {
    pub source_globs: Vec<String>,
    pub test_globs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum GuardrailRule {
    #[serde(rename_all = "camelCase")]
    Boundary {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        from: Vec<String>,
        disallow: Vec<String>,
        #[serde(default)]
        allow: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    RequirePattern {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        files: Vec<String>,
        #[serde(default)]
        exclude: Option<Vec<String>>,
        when: String,
        require: String,
        #[serde(default)]
        scope: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    ForbidPattern {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        files: Vec<String>,
        #[serde(default)]
        exclude: Option<Vec<String>>,
        pattern: String,
        #[serde(default)]
        ignore_comments: Option<bool>,
        #[serde(default)]
        multiline: Option<bool>,
    },
    #[serde(rename_all = "camelCase")]
    AstInvariant {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        #[serde(default)]
        files: Option<Vec<String>>,
        #[serde(default)]
        exclude: Option<Vec<String>>,
        check: String,
    },
    #[serde(rename_all = "camelCase")]
    FilePolicy {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        #[serde(default)]
        max_changed_lines: Option<usize>,
        #[serde(default)]
        max_changed_files: Option<usize>,
        #[serde(default)]
        require_test_co_change: Option<RequireTestCoChange>,
        #[serde(default)]
        sensitive_paths: Option<Vec<String>>,
    },
    #[serde(rename_all = "camelCase")]
    ApiContract {
        id: String,
        name: String,
        #[serde(default)]
        description: Option<String>,
        severity: Severity,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        remediation: Option<String>,
        files: Vec<String>,
        #[serde(default)]
        exclude: Option<Vec<String>>,
        #[serde(default)]
        allow_return_type_change: Option<bool>,
    },
}

impl GuardrailRule {
    pub fn id(&self) -> &str {
        match self {
            GuardrailRule::Boundary { id, .. }
            | GuardrailRule::RequirePattern { id, .. }
            | GuardrailRule::ForbidPattern { id, .. }
            | GuardrailRule::AstInvariant { id, .. }
            | GuardrailRule::FilePolicy { id, .. }
            | GuardrailRule::ApiContract { id, .. } => id,
        }
    }

    pub fn is_enabled(&self) -> bool {
        let e = match self {
            GuardrailRule::Boundary { enabled, .. }
            | GuardrailRule::RequirePattern { enabled, .. }
            | GuardrailRule::ForbidPattern { enabled, .. }
            | GuardrailRule::AstInvariant { enabled, .. }
            | GuardrailRule::FilePolicy { enabled, .. }
            | GuardrailRule::ApiContract { enabled, .. } => *enabled,
        };
        e.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationConfig {
    pub max_mutants: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub min_score: Option<u32>,
    pub concurrency: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmConfig {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssayConfig {
    pub version: Option<u32>,
    pub preset: Option<String>,
    pub ignore: Option<Vec<String>>,
    pub entrypoints: Option<Vec<String>>,
    pub critical_paths: Option<Vec<String>>,
    pub test_command: Option<String>,
    pub fail_on: Option<Severity>,
    pub rules: Option<Vec<GuardrailRule>>,
    pub mutation: Option<MutationConfig>,
    pub llm: Option<LlmConfig>,
}

#[derive(Debug, Clone, Default)]
pub struct RunAssayOptions {
    pub cwd: std::path::PathBuf,
    pub base_ref: Option<String>,
    pub staged: bool,
    pub all_files: bool,
    pub files: Option<Vec<String>>,
    pub config_path: Option<String>,
    pub spec_path: Option<String>,
    pub run_guardrails: bool,
    pub run_diff_analysis: bool,
    pub run_redteam: bool,
    pub test_command: Option<String>,
    pub max_mutants: Option<usize>,
    pub concurrency: Option<usize>,
    pub llm_provider: Option<String>,
    pub llm_model: Option<String>,
    pub fail_on: Option<Severity>,
}
