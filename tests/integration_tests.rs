use assay_verify::ast::{analyze_file_content, analyze_repository_files, extract_function_spans};
use assay_verify::config::{load_config, write_starter_config};
use assay_verify::diff::parse_unified_diff;
use assay_verify::git::walk_project_files;
use assay_verify::glob::match_any_glob;
use assay_verify::mutator::generate_mutants_for_file;
use assay_verify::reporters::format_report;
use assay_verify::run_assay;
use assay_verify::types::{FileStatus, Language, RunAssayOptions, SideEffectCategory};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .status()
        .expect("failed to execute git");
    assert!(status.success(), "git {:?} failed in {}", args, cwd.display());
}

fn init_git_repo(dir: &Path) {
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Test User"]);
    git(dir, &["config", "user.email", "test@example.com"]);
}

#[test]
fn test_unified_diff_parser_and_glob_matching() {
    let sample_diff = "\
diff --git a/src/billing.ts b/src/billing.ts
index 1111111..2222222 100644
--- a/src/billing.ts
+++ b/src/billing.ts
@@ -10,3 +10,4 @@ export function charge() {
   const x = 1;
-  return x;
+  const fee = x * 0.03;
+  return x + fee;
diff --git a/src/old.ts b/src/new.ts
similarity index 90%
rename from src/old.ts
rename to src/new.ts
";
    let parsed = parse_unified_diff(sample_diff);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].path, "src/billing.ts");
    assert_eq!(parsed[0].status, FileStatus::Modified);
    assert_eq!(parsed[0].additions, 2);
    assert_eq!(parsed[0].deletions, 1);
    assert!(parsed[0].added_line_numbers.contains(&11));
    assert!(parsed[0].added_line_numbers.contains(&12));
    assert_eq!(parsed[1].status, FileStatus::Renamed);
    assert_eq!(parsed[1].old_path.as_deref(), Some("src/old.ts"));
    assert_eq!(parsed[1].path, "src/new.ts");

    let patterns = vec![
        "src/**/*.{ts,tsx}".to_string(),
        "!**/*.test.ts".to_string(),
    ];
    assert!(match_any_glob("src/services/auth.ts", &patterns));
    assert!(match_any_glob("src/ui/Button.tsx", &patterns));
    assert!(!match_any_glob("src/services/auth.test.ts", &patterns));
}

#[test]
fn test_five_language_treesitter_ast_and_side_effects() {
    let all = BTreeSet::new();

    // 1. TypeScript
    let ts_src = r#"
export interface ChargeInput {
  amountCents: number;
  currency?: string;
}
export async function createCharge(input: ChargeInput, retries = 3): Promise<string> {
  await fetch("https://api.stripe.com/v1/charges");
  return "ch_123";
}
"#;
    let ts = analyze_file_content("src/billing.ts", ts_src, &all, None);
    assert_eq!(ts.language, Language::Typescript);
    assert!(ts.symbols.iter().any(|s| s.name == "ChargeInput" && s.exported));
    assert!(ts
        .symbols
        .iter()
        .any(|s| s.name == "createCharge" && s.exported && s.is_async && s.params.len() == 2));
    assert!(ts.side_effects.contains(&SideEffectCategory::Network));
    assert!(ts.side_effects.contains(&SideEffectCategory::MoneyBilling));

    // 2. Python
    let py_src = r#"
import subprocess

def run_job(tenant_id: str, timeout: int = 30) -> bool:
    subprocess.run(["echo", tenant_id], check=True)
    return True
"#;
    let py = analyze_file_content("jobs/worker.py", py_src, &all, None);
    assert_eq!(py.language, Language::Python);
    assert!(py.symbols.iter().any(|s| s.name == "run_job" && s.exported));
    assert!(py.side_effects.contains(&SideEffectCategory::ProcessExec));
    assert_eq!(extract_function_spans("jobs/worker.py", py_src).len(), 1);

    // 3. Go
    let go_src = r#"
package store

func FetchInvoice(tenantID string, limit int) error {
    return nil
}
"#;
    let go = analyze_file_content("store/invoice.go", go_src, &all, None);
    assert_eq!(go.language, Language::Go);
    assert!(go
        .symbols
        .iter()
        .any(|s| s.name == "FetchInvoice" && s.exported && s.params.len() == 2));
    assert_eq!(extract_function_spans("store/invoice.go", go_src).len(), 1);

    // 4. Rust
    let rs_src = r#"
pub struct LedgerEntry {
    pub cents: i64,
}

pub fn record_transfer(tenant_id: &str, amount_cents: i64, memo: Option<&str>) -> Result<(), String> {
    let _ = (tenant_id, amount_cents, memo);
    Ok(())
}
"#;
    let rs = analyze_file_content("src/ledger.rs", rs_src, &all, None);
    assert_eq!(rs.language, Language::Rust);
    assert!(rs.symbols.iter().any(|s| s.name == "LedgerEntry" && s.exported));
    let fn_sym = rs
        .symbols
        .iter()
        .find(|s| s.name == "record_transfer")
        .expect("record_transfer symbol");
    assert!(fn_sym.exported);
    assert_eq!(fn_sym.params.len(), 3);
    assert!(fn_sym.params[2].optional); // Option<&str>
}

#[test]
fn test_tsconfig_path_aliases_blast_radius_and_circular_test_warning() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    init_git_repo(root);

    fs::write(
        root.join("tsconfig.json"),
        r#"{
  // JSONC comment in tsconfig!
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@/*": ["src/*"],
    }
  }
}"#,
    )
    .unwrap();

    fs::create_dir_all(root.join("src/db")).unwrap();
    fs::create_dir_all(root.join("src/services")).unwrap();
    fs::create_dir_all(root.join("src/routes")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/db/repo.ts"),
        "export function getUser(id: string): string { return id; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/services/userService.ts"),
        "import { getUser } from '@/db/repo';\nexport function loadProfile(id: string) { return getUser(id); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/routes/userRoute.ts"),
        "import { loadProfile } from '@/services/userService';\nexport function handler(id: string) { return loadProfile(id); }\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/user.test.ts"),
        "import { loadProfile } from '@/services/userService';\nexpect(loadProfile('1')).toBe('1');\nexpect(loadProfile('2')).toBe('2');\n",
    )
    .unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial"]);

    // Modify core repo AND weaken test assertion simultaneously (circular test risk!)
    fs::write(
        root.join("src/db/repo.ts"),
        "export function getUser(id: string): string { return id.trim(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/user.test.ts"),
        "import { loadProfile } from '@/services/userService';\nexpect(loadProfile('1')).toBeTruthy();\n",
    )
    .unwrap();

    let report = run_assay(RunAssayOptions {
        cwd: root.to_path_buf(),
        run_guardrails: true,
        run_diff_analysis: true,
        ..Default::default()
    })
    .unwrap();

    // `@/db/repo` -> `src/services/userService.ts` (direct) -> `src/routes/userRoute.ts` (transitive entrypoint!)
    assert!(report
        .blast_radius
        .direct_dependents
        .contains(&"src/services/userService.ts".to_string()));
    assert!(report
        .blast_radius
        .transitive_dependents
        .contains(&"src/routes/userRoute.ts".to_string()));
    assert!(report
        .blast_radius
        .impacted_entrypoints
        .contains(&"src/routes/userRoute.ts".to_string()));
    assert!(!report.blast_radius.circular_test_warnings.is_empty());
}

#[test]
fn test_git_merge_base_and_api_contract_breakages() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    init_git_repo(root);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/payments.ts"),
        r#"export interface PaymentOptions {
  currency: string;
}
export interface SafeExpandOptions {
  currency: string;
}
export function chargeCard(amount: number, token: string): boolean {
  return amount > 0 && token.length > 0;
}
export function refundCard(txId: string, reason?: string): boolean {
  return txId.length > 0;
}
export function legacyHelper(): string {
  return "ok";
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/index.ts"),
        "export { chargeCard, legacyHelper } from './payments';\n",
    )
    .unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base api"]);

    // Create feature branch and advance main independently to exercise `main...HEAD` merge-base!
    git(root, &["checkout", "-b", "feature/v2"]);
    fs::write(
        root.join("src/payments.ts"),
        r#"export interface PaymentOptions {
  currency: string;
  tenantId: string;
}
export interface SafeExpandOptions {
  currency: string;
  idempotencyKey?: string;
}
export function chargeCard(amount: number): boolean {
  return amount > 0;
}
export function refundCard(txId: string, reason: string, actorId: string): boolean {
  return txId.length > 0 && reason.length > 0 && actorId.length > 0;
}
function legacyHelper(): string {
  return "unexported";
}
"#,
    )
    .unwrap();
    // Remove `legacyHelper` from barrel re-export in `src/index.ts`
    fs::write(
        root.join("src/index.ts"),
        "export { chargeCard } from './payments';\n",
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "breaking api updates"]);

    // Advance main with unrelated file so `main` != `merge-base(main, HEAD)`
    git(root, &["checkout", "main"]);
    fs::write(root.join("README.md"), "# Main branch update\n").unwrap();
    git(root, &["add", "README.md"]);
    git(root, &["commit", "-m", "docs on main"]);
    git(root, &["checkout", "feature/v2"]);

    let report = run_assay(RunAssayOptions {
        cwd: root.to_path_buf(),
        base_ref: Some("main...HEAD".to_string()),
        run_guardrails: true,
        run_diff_analysis: true,
        ..Default::default()
    })
    .unwrap();

    let kinds: Vec<(&str, &str)> = report
        .api_breakages
        .iter()
        .map(|b| (b.symbol.as_str(), b.kind.as_str()))
        .collect();

    // 1. `chargeCard` had parameter `token` removed (`param-removed`)
    assert!(kinds.contains(&("chargeCard", "param-removed")));
    // 2. `refundCard` had optional `reason?` tightened or required `actorId` added
    assert!(
        kinds.contains(&("refundCard", "param-added-required"))
            || kinds.contains(&("refundCard", "param-became-required"))
    );
    // 3. `legacyHelper` removed from both `src/payments.ts` and barrel `src/index.ts`
    assert_eq!(
        report
            .api_breakages
            .iter()
            .filter(|b| b.symbol == "legacyHelper" && b.kind == "removed-export")
            .count(),
        2
    );
    // 4. `PaymentOptions` added required field `tenantId` -> breaking (`interface-member-added-required`)
    assert!(report
        .api_breakages
        .iter()
        .any(|b| b.symbol == "PaymentOptions"));
    // 5. `SafeExpandOptions` only added optional `idempotencyKey?: string` -> NOT breaking!
    assert!(!report
        .api_breakages
        .iter()
        .any(|b| b.symbol == "SafeExpandOptions"));
}

#[test]
fn test_guardrails_multiline_sql_and_python_go_rust_function_scope() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(
        root.join(".assay.yml"),
        r#"version: 1
preset: recommended
rules:
  - id: sec/tenant-scoped-db
    name: Repository queries must enforce tenant scoping inside the querying function
    type: require-pattern
    severity: critical
    files: ["repo/**/*"]
    when: "SELECT\\s+\\*\\s+FROM\\s+orders"
    require: "tenant_id|tenantId"
    scope: function
"#,
    )
    .unwrap();

    fs::create_dir_all(root.join("repo")).unwrap();

    // Multi-line SQL template string interpolation in TS
    fs::write(
        root.join("repo/orders.ts"),
        "export function unsafeQuery(db: any, userId: string) {\n  return db.query(`\n    SELECT *\n    FROM users\n    WHERE id = '${userId}'\n  `);\n}\n",
    )
    .unwrap();

    // Python: first function has tenant_id, second function queries orders WITHOUT tenant_id!
    fs::write(
        root.join("repo/store.py"),
        "def safe_orders(db, tenant_id):\n    return db.execute('SELECT * FROM orders WHERE tenant_id = ?', (tenant_id,))\n\ndef leaky_orders(db):\n    return db.execute('SELECT * FROM orders')\n",
    )
    .unwrap();

    // Go: leaky function without tenantId
    fs::write(
        root.join("repo/store.go"),
        "package repo\nfunc LeakyGo(db Db) { db.Query(\"SELECT * FROM orders\") }\n",
    )
    .unwrap();

    // Rust: leaky function without tenant_id
    fs::write(
        root.join("repo/store.rs"),
        "pub fn leaky_rust(sql: &mut Vec<&str>) { sql.push(\"SELECT * FROM orders\"); }\n",
    )
    .unwrap();

    let report = run_assay(RunAssayOptions {
        cwd: root.to_path_buf(),
        all_files: true,
        run_guardrails: true,
        run_diff_analysis: false,
        ..Default::default()
    })
    .unwrap();

    // Multiline SQL injection caught in `repo/orders.ts`
    assert!(report
        .guardrails
        .iter()
        .any(|g| g.rule_id == "assay/no-raw-sql-interpolation" && g.file == "repo/orders.ts"));

    // Function-scoped `require-pattern` caught `leaky_orders` (line 4), `LeakyGo`, and `leaky_rust`, while sparing `safe_orders`!
    let tenant_violations: Vec<_> = report
        .guardrails
        .iter()
        .filter(|g| g.rule_id == "sec/tenant-scoped-db")
        .collect();
    assert_eq!(tenant_violations.len(), 3);
    assert!(tenant_violations
        .iter()
        .any(|v| v.file == "repo/store.py" && v.line == 4));
    assert!(tenant_violations.iter().any(|v| v.file == "repo/store.go"));
    assert!(tenant_violations.iter().any(|v| v.file == "repo/store.rs"));
}

#[test]
fn test_assumptions_denoising_and_audited_suppressions() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    init_git_repo(root);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/base.ts"), "export const v = 1;\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "init"]);

    fs::write(
        root.join("src/users.ts"),
        r#"export function sumBounded(items: number[]): number {
  let acc = 0;
  for (let i = 0; i < items.length; i++) {
    acc += items[i]!;
  }
  return acc;
}

export function findAdminEmail(users: Array<{ role: string; email: string }>): string {
  return users.find((u) => u.role === "admin")!.email;
}

export function legacyEval(expr: string) {
  // assay-ignore assay/no-eval-or-unsafe-exec: sandboxed migration script approved by security
  return eval(expr);
}
"#,
    )
    .unwrap();

    let report = run_assay(RunAssayOptions {
        cwd: root.to_path_buf(),
        all_files: true,
        run_guardrails: true,
        run_diff_analysis: true,
        ..Default::default()
    })
    .unwrap();

    // `items[i]!` inside `i < items.length` loop is de-noised (0 nullability findings on line 4),
    // while unguarded `users.find(...)!` on line 10 IS flagged!
    assert!(!report.assumptions.iter().any(|a| a.line == 4));
    assert!(report
        .assumptions
        .iter()
        .any(|a| a.file == "src/users.ts" && a.line == 10));

    // `eval(expr)` was suppressed by `// assay-ignore`, AND recorded in `suppressions` + `comprehension_checklist`!
    assert!(!report
        .guardrails
        .iter()
        .any(|g| g.rule_id == "assay/no-eval-or-unsafe-exec"));
    assert_eq!(report.summary.suppressed_count, 1);
    assert!(report
        .comprehension_checklist
        .iter()
        .any(|c| c.category.contains("assay-ignore") && c.priority == "must-verify"));
}

#[test]
fn test_fintech_api_end_to_end_spec_and_parallel_mutation() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fintech_dir = manifest_dir.join("examples/fintech-api");
    let before_billing = fs::read_to_string(fintech_dir.join("src/services/billingService.js")).unwrap();

    let report = run_assay(RunAssayOptions {
        cwd: fintech_dir.clone(),
        all_files: true,
        spec_path: Some("spec.md".to_string()),
        llm_provider: Some("mock".to_string()),
        run_guardrails: true,
        run_diff_analysis: true,
        run_redteam: true,
        max_mutants: Some(8),
        concurrency: Some(2),
        ..Default::default()
    })
    .unwrap();

    assert_eq!(report.summary.verdict, "BLOCK");
    // Caught UI -> DB architectural boundary violation & missing tenantId
    assert!(report.guardrails.iter().any(|g| g.rule_id == "arch/no-ui-to-db"));
    assert!(report
        .guardrails
        .iter()
        .any(|g| g.rule_id == "security/tenant-scoped-queries"));
    // Offline mock spec audit caught floating-point money / silent USD fallback mismatches
    let sa = report.spec_audit.as_ref().expect("spec_audit present");
    assert!(!sa.mismatches.is_empty());

    // Live isolated parallel mutation testing ran against `node --test` and caught surviving mutants!
    let mut_rep = report.mutation.as_ref().expect("mutation report present");
    assert!(mut_rep.skipped_reason.is_none(), "unexpected skip: {:?}", mut_rep.skipped_reason);
    assert!(mut_rep.total_mutants >= 4);
    assert!(mut_rep.killed >= 1);
    assert!(mut_rep.survived >= 1);
    assert!(!mut_rep.probes.is_empty());

    // Working tree file in `examples/fintech-api` is 100% untouched!
    let after_billing = fs::read_to_string(fintech_dir.join("src/services/billingService.js")).unwrap();
    assert_eq!(before_billing, after_billing);
}

#[test]
fn test_multilang_treesitter_mutator_and_python_unittest_execution() {
    // 1. Go `if err := foo(); err != nil` skips `guard-bypass` so `err` isn't unused, while mutating `err != nil`!
    let go_code = "package p\nfunc Run() error {\n\tif err := work(); err != nil {\n\t\treturn err\n\t}\n\tif ready {\n\t\tcommit()\n\t}\n\treturn nil\n}\n";
    let go_mutants = generate_mutants_for_file("p.go", go_code, None, 20);
    assert!(go_mutants.iter().any(|m| m.line == 3 && m.operator == "equality-flip"));
    assert!(!go_mutants.iter().any(|m| m.line == 3 && m.operator == "guard-bypass"));
    assert!(go_mutants.iter().any(|m| m.line == 6 && m.operator == "guard-bypass"));

    // 2. Rust skips `#[cfg(test)] mod tests` and `if let Some(x) = opt`, while mutating production functions!
    let rs_code = r#"pub fn allow_withdrawal(balance: i64, amount: i64, frozen: bool) -> bool {
    if frozen {
        return false;
    }
    if let Some(limit) = Some(10_000) {
        return amount <= balance && amount <= limit;
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn internal_test() {
        assert!(1 < 2);
    }
}
"#;
    let rs_mutants = generate_mutants_for_file("src/bank.rs", rs_code, None, 20);
    assert!(!rs_mutants.is_empty());
    assert!(rs_mutants.iter().all(|m| m.line < 11), "must never mutate #[cfg(test)] module");
    assert!(!rs_mutants.iter().any(|m| m.line == 5 && m.operator == "guard-bypass"));

    // 3. Live isolated Python mutation run using `python3 -m unittest`
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::write(
        root.join(".assay.yml"),
        "version: 1\npreset: minimal\ntestCommand: \"python3 -m unittest discover -s tests\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("pkg")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pkg/__init__.py"), "").unwrap();
    fs::write(
        root.join("pkg/discount.py"),
        "def compute_discount(total: int, vip: bool) -> int:\n    if total <= 0:\n        raise ValueError('negative')\n    if vip and total >= 100:\n        return 20\n    return 0\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_discount.py"),
        "import unittest\nfrom pkg.discount import compute_discount\n\nclass TestDiscount(unittest.TestCase):\n    def test_vip(self):\n        self.assertEqual(compute_discount(200, True), 20)\n        self.assertEqual(compute_discount(50, False), 0)\n",
    )
    .unwrap();

    let rep = run_assay(RunAssayOptions {
        cwd: root.to_path_buf(),
        all_files: true,
        run_guardrails: false,
        run_diff_analysis: false,
        run_redteam: true,
        max_mutants: Some(6),
        concurrency: Some(2),
        ..Default::default()
    })
    .unwrap();

    let m = rep.mutation.expect("python mutation report");
    assert!(m.skipped_reason.is_none(), "skip: {:?}", m.skipped_reason);
    assert!(m.total_mutants >= 3);
    assert!(m.killed >= 1);
}

#[test]
fn test_single_pass_cli_multi_artifact_outputs_and_init() {
    let bin = env!("CARGO_BIN_EXE_assay");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fintech_dir = manifest_dir.join("examples/fintech-api");
    let out_tmp = TempDir::new().unwrap();

    let json_p = out_tmp.path().join("report.json");
    let md_p = out_tmp.path().join("report.md");
    let sarif_p = out_tmp.path().join("report.sarif");
    let html_p = out_tmp.path().join("report.html");

    let output = Command::new(bin)
        .args([
            "check",
            "--all",
            "--no-fail",
            "--cwd",
            fintech_dir.to_str().unwrap(),
            "--json",
            json_p.to_str().unwrap(),
            "--markdown",
            md_p.to_str().unwrap(),
            "--sarif",
            sarif_p.to_str().unwrap(),
            "--html",
            html_p.to_str().unwrap(),
        ])
        .output()
        .expect("run assay binary");
    assert!(output.status.success());

    let json_val: Value = serde_json::from_str(&fs::read_to_string(&json_p).unwrap()).unwrap();
    assert_eq!(json_val["summary"]["verdict"], "BLOCK");

    let sarif_val: Value = serde_json::from_str(&fs::read_to_string(&sarif_p).unwrap()).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");
    assert!(!sarif_val["runs"][0]["results"].as_array().unwrap().is_empty());

    let md_str = fs::read_to_string(&md_p).unwrap();
    assert!(md_str.contains("## Comprehension Gate Checklist"));

    let html_str = fs::read_to_string(&html_p).unwrap();
    assert!(html_str.contains("<!DOCTYPE html>"));
    assert!(html_str.contains("Copy PR Sign-Off Markdown"));

    // Also test `write_starter_config` / `assay init`
    let init_dir = out_tmp.path().join("fresh-proj");
    let cfg_path = write_starter_config(&init_dir, "strict", false).unwrap();
    assert!(cfg_path.exists());
    assert!(write_starter_config(&init_dir, "strict", false).is_err());
    let loaded = load_config(&init_dir, None).unwrap();
    assert_eq!(loaded.config.preset.as_deref(), Some("strict"));
}

#[test]
fn test_mcp_stdio_dual_framing_newline_and_content_length() {
    let bin = env!("CARGO_BIN_EXE_assay");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fintech_dir = manifest_dir.join("examples/fintech-api");

    let mut child = Command::new(bin)
        .args(["mcp", "--cwd", fintech_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn assay mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    // 1. Modern newline-delimited JSON-RPC framing (`initialize` + notification + `tools/list`)
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05"}}}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
    stdin.flush().unwrap();

    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let resp1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(resp1["id"], 1);
    assert_eq!(resp1["result"]["serverInfo"]["name"], "assay-verify");

    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["id"], 2);
    assert_eq!(resp2["result"]["tools"].as_array().unwrap().len(), 5);

    // 2. Classic LSP `Content-Length` header framing (`tools/call` -> `assay_guard`)
    let call_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"assay_guard","arguments":{"allFiles":true}}}"#;
    write!(
        stdin,
        "Content-Length: {}\r\n\r\n{}",
        call_body.len(),
        call_body
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut hdr = String::new();
    reader.read_line(&mut hdr).unwrap();
    assert!(hdr.to_ascii_lowercase().starts_with("content-length:"));
    let len: usize = hdr["Content-Length:".len()..].trim().parse().unwrap();

    let mut blank = String::new();
    reader.read_line(&mut blank).unwrap();

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).unwrap();
    let resp3: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(resp3["id"], 3);
    assert_eq!(resp3["result"]["isError"], true); // BLOCK verdict on fintech-api defects!
    let report_txt = resp3["result"]["content"][0]["text"].as_str().unwrap();
    assert!(report_txt.contains("arch/no-ui-to-db"));

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn test_assay_dogfoods_its_own_rust_architecture() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let files = walk_project_files(&manifest_dir, &["target/**".to_string(), "examples/**".to_string()]);
    assert!(files.contains(&"src/engine.rs".to_string()));
    let analyses = analyze_repository_files(&manifest_dir, &files);
    assert!(analyses.contains_key("src/mutator.rs"));

    let report = run_assay(RunAssayOptions {
        cwd: manifest_dir,
        all_files: true,
        run_guardrails: true,
        run_diff_analysis: true,
        ..Default::default()
    })
    .unwrap();

    // Zero blocking architectural or guardrail violations on Assay's own Rust codebase!
    assert_ne!(
        report.summary.verdict,
        "BLOCK",
        "Self-dogfood blocking violations: {:?}",
        report.guardrails
    );
    let rendered = format_report(&report, "terminal", false);
    assert!(rendered.contains("ASSAY v0.3.0"));
}
