use assay_verify::config::write_starter_config;
use assay_verify::mcp::start_mcp_server;
use assay_verify::reporters::format_report;
use assay_verify::types::{RunAssayOptions, Severity};
use assay_verify::run_assay;
use clap::{Args, Parser, Subcommand};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "assay",
    version,
    about = "Assay — High-speed native verification & comprehension engine for AI-assisted engineering"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    top_verify: VerifyArgs,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run full multi-layer verification (guardrails, assumptions, API contracts, blast radius, Comprehension Gate)
    Check(VerifyArgs),
    /// Fast architectural & domain guardrail scan only
    Guard(VerifyArgs),
    /// Analyze diff for implicit AI assumptions, API contract breakages, and blast radius
    Diff(VerifyArgs),
    /// Execute isolated parallel blast-radius-targeted mutation testing & adversarial probes
    Redteam(VerifyArgs),
    /// Start the Assay Model Context Protocol (MCP) server over stdio
    Mcp {
        /// Working directory for resolving `.assay.yml` and git repository root
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Scaffold a starter `.assay.yml` configuration file
    Init {
        /// Rule preset (`minimal`, `recommended`, `strict`)
        #[arg(long, default_value = "recommended")]
        preset: String,
        /// Overwrite existing `.assay.yml` if present
        #[arg(long)]
        force: bool,
        /// Target project directory
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
}

#[derive(Args, Debug, Clone, Default)]
struct VerifyArgs {
    /// Git base ref for diffing (e.g. `main`, `HEAD~1`, `origin/main...HEAD`)
    #[arg(long = "base")]
    base_ref: Option<String>,

    /// Inspect staged git changes (`git diff --cached`)
    #[arg(long)]
    staged: bool,

    /// Scan all project files instead of only git diff
    #[arg(long = "all")]
    all_files: bool,

    /// Explicit file paths to verify (comma-separated or space-separated)
    #[arg(long, value_delimiter = ',', num_args = 1..)]
    files: Option<Vec<String>>,

    /// Path to `.assay.yml` configuration file
    #[arg(short, long)]
    config: Option<String>,

    /// Markdown/text specification file for spec-vs-diff alignment audit
    #[arg(long)]
    spec: Option<String>,

    /// LLM provider for `--spec` audit (`openai`, `anthropic`, `gemini`, `ollama`, `mock`, `none`)
    #[arg(long)]
    llm: Option<String>,

    /// LLM model override
    #[arg(long)]
    model: Option<String>,

    /// Also run isolated adversarial mutation testing during `check`
    #[arg(long)]
    redteam: bool,

    /// Override test command for mutation testing
    #[arg(long = "test-cmd")]
    test_cmd: Option<String>,

    /// Maximum mutants to test
    #[arg(long = "max-mutants")]
    max_mutants: Option<usize>,

    /// Number of parallel isolated worker sandboxes for mutation testing
    #[arg(long)]
    concurrency: Option<usize>,

    /// Minimum severity that causes `BLOCK` exit code 1 (`critical`, `high`, `medium`, `low`, `info`)
    #[arg(long = "fail-on")]
    fail_on: Option<String>,

    /// Primary output format (`terminal`, `json`, `markdown`, `sarif`, `html`)
    #[arg(short, long, default_value = "terminal")]
    format: String,

    /// Write primary output to file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Write companion JSON report in the same single verification pass
    #[arg(long)]
    json: Option<PathBuf>,

    /// Write companion Markdown PR report in the same single verification pass
    #[arg(long)]
    markdown: Option<PathBuf>,

    /// Write companion SARIF v2.1.0 report in the same single verification pass
    #[arg(long)]
    sarif: Option<PathBuf>,

    /// Write companion standalone interactive HTML report in the same single verification pass
    #[arg(long)]
    html: Option<PathBuf>,

    /// Disable ANSI terminal colors
    #[arg(long = "no-color")]
    no_color: bool,

    /// Always exit 0 even when verdict is `BLOCK` (advisory mode)
    #[arg(long = "no-fail")]
    no_fail: bool,

    /// Working directory to run Assay against
    #[arg(long)]
    cwd: Option<PathBuf>,
}

fn parse_severity_flag(raw: &str) -> Result<Severity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        other => Err(format!(
            "Invalid --fail-on severity `{other}` (expected critical, high, medium, low, or info)"
        )),
    }
}

fn write_artifact_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating directory {}: {e}", parent.display()))?;
        }
    }
    fs::write(path, content).map_err(|e| format!("Failed writing {}: {e}", path.display()))
}

fn execute_verify(
    args: VerifyArgs,
    run_guardrails: bool,
    run_diff_analysis: bool,
    force_redteam: bool,
) -> ExitCode {
    let cwd = args
        .cwd
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let fail_on = match args.fail_on.as_deref().map(parse_severity_flag).transpose() {
        Ok(sev) => sev,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::from(2);
        }
    };

    let opts = RunAssayOptions {
        cwd,
        base_ref: args.base_ref,
        staged: args.staged,
        all_files: args.all_files,
        files: args.files,
        config_path: args.config,
        spec_path: args.spec,
        run_guardrails,
        run_diff_analysis,
        run_redteam: force_redteam || args.redteam,
        test_command: args.test_cmd,
        max_mutants: args.max_mutants,
        concurrency: args.concurrency,
        llm_provider: args.llm,
        llm_model: args.model,
        fail_on,
    };

    let report = match run_assay(opts) {
        Ok(rep) => rep,
        Err(err) => {
            eprintln!("Assay error: {err}");
            return ExitCode::from(2);
        }
    };

    // Write any requested companion artifacts from the single verification pass
    let companions: [(&Option<PathBuf>, &str); 4] = [
        (&args.json, "json"),
        (&args.markdown, "markdown"),
        (&args.sarif, "sarif"),
        (&args.html, "html"),
    ];
    for (dest_opt, fmt) in companions {
        if let Some(dest) = dest_opt {
            let rendered = format_report(&report, fmt, false);
            if let Err(err) = write_artifact_file(dest, &rendered) {
                eprintln!("Assay output error: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let use_color = !args.no_color
        && args.output.is_none()
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal();
    let primary = format_report(&report, &args.format, use_color);

    if let Some(ref out_path) = args.output {
        if let Err(err) = write_artifact_file(out_path, &primary) {
            eprintln!("Assay output error: {err}");
            return ExitCode::from(2);
        }
    } else {
        println!("{primary}");
    }

    if !args.no_fail && report.summary.verdict == "BLOCK" {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Check(args)) => execute_verify(args, true, true, false),
        Some(Commands::Guard(args)) => execute_verify(args, true, false, false),
        Some(Commands::Diff(args)) => execute_verify(args, false, true, false),
        Some(Commands::Redteam(args)) => execute_verify(args, false, false, true),
        Some(Commands::Mcp { cwd }) => {
            let dir = cwd
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            if let Err(err) = start_mcp_server(&dir) {
                eprintln!("Assay MCP server error: {err}");
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Some(Commands::Init { preset, force, cwd }) => {
            let dir = cwd
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            match write_starter_config(&dir, &preset, force) {
                Ok(path) => {
                    println!("Created Assay configuration at {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Assay init error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        None => execute_verify(cli.top_verify, true, true, false),
    }
}
