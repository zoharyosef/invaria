use std::io::IsTerminal;

use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, ContentArrangement, Table};
use owo_colors::OwoColorize;

use crate::engine::{RuleRunResult, Violation};

/// Render the verification summary table and detailed violation reproductions to stdout.
pub fn render_terminal_report(results: &[RuleRunResult], dry_run: bool) {
    let use_color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();

    if dry_run {
        let total_planned: usize = results.iter().map(|r| r.planned_requests.len()).sum();
        println!(
            "Dry-run plan: {total_planned} request(s) across {} rule(s) (no network traffic sent)",
            results.len()
        );
        for res in results {
            println!(
                "  Rule '{}' ({}): {} planned request(s)",
                res.rule_id,
                res.rule_type,
                res.planned_requests.len()
            );
            for req in &res.planned_requests {
                println!("    [{}] {} {}", req.actor, req.method, req.url);
            }
        }
        println!();
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        "Rule ID",
        "Type",
        "Requests Sent",
        "Status",
        "Duration",
    ]);

    let mut all_violations: Vec<&Violation> = Vec::new();

    for res in results {
        let failed = !res.violations.is_empty();
        let status_text = if dry_run {
            "DRY-RUN".to_string()
        } else if failed {
            if use_color {
                "FAIL".red().bold().to_string()
            } else {
                "FAIL".to_string()
            }
        } else if use_color {
            "PASS".green().bold().to_string()
        } else {
            "PASS".to_string()
        };

        table.add_row(vec![
            Cell::new(&res.rule_id),
            Cell::new(res.rule_type),
            Cell::new(res.requests_sent),
            Cell::new(status_text),
            Cell::new(format!("{} ms", res.duration_ms)),
        ]);

        for v in &res.violations {
            all_violations.push(v);
        }
    }

    println!("{table}");

    if !all_violations.is_empty() {
        println!();
        let header = format!("Detected {} invariant violation(s):", all_violations.len());
        if use_color {
            println!("{}", header.red().bold());
        } else {
            println!("{header}");
        }

        for (idx, v) in all_violations.iter().enumerate() {
            println!();
            println!(
                "  {}. [{} / {}] {}",
                idx + 1,
                v.sarif_rule_id,
                v.rule_id,
                v.summary
            );
            println!("     Evidence: {}", v.evidence);
            println!("     Reproduce: {}", v.curl_repro);
        }
    }
}
