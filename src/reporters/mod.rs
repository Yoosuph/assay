pub mod html;
pub mod markdown;
pub mod sarif;
pub mod terminal;

use crate::types::AssayReport;

pub fn format_report(report: &AssayReport, format: &str, use_color: bool) -> String {
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string()),
        "markdown" | "md" => markdown::render_markdown_report(report),
        "sarif" => sarif::render_sarif_report(report),
        "html" => html::render_html_report(report),
        _ => terminal::render_terminal_report(report, use_color),
    }
}
