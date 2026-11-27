//! Differential test: the Rust guest core vs. the Python reference auditor (RQ2).
//!
//! Reads `reference/reference_cisco_ios.jsonl` (written by export_reference.py),
//! re-audits every config with the Rust parser and evaluator, and compares every
//! observation (detected / unsupported / value / line) and every verdict.
//!
//!   cargo run --release --example difftest -- <repo root> [--show N] [--reference FILE]
//!
//! `--reference` selects another oracle file in the reference directory, e.g.
//! `reference_fuzz.jsonl` from fuzz_reference.py. `--json FILE` also writes the
//! per-class counts as JSON, which scripts/make_tables.py turns into the paper's
//! fidelity table.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use zkaudit_core::eval::{self, py_eq, RulePack};
use zkaudit_core::{rulepack, statement};

#[derive(Default)]
struct ClassStats {
    configs: usize,
    verdicts_all_agree: usize,
    verdict_total: usize,
    verdict_agree: usize,
    field_total: usize,
    field_agree: usize,
    line_disagree: usize,
    error_agree: usize,
    error_disagree: usize,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let repo = PathBuf::from(args.get(1).expect("usage: difftest <repo root> [--show N]"));
    let show: usize = args.iter().position(|a| a == "--show").and_then(|i| args.get(i + 1)).map_or(15, |n| n.parse().unwrap());
    let reference_dir = repo.join("research/zk-compliance/reference");

    let rulepack_file = args
        .iter()
        .position(|a| a == "--rulepack")
        .and_then(|i| args.get(i + 1))
        .map_or("rulepack_cis_cisco_ios.json", |s| s);
    let json_pack: RulePack =
        serde_json::from_slice(&fs::read(reference_dir.join(rulepack_file)).unwrap()).unwrap();
    // Evaluate through the compiled form the guest decodes, so this test also
    // covers rule-pack compilation (RQ6 O3).
    let pack = rulepack::decode(&rulepack::compile(&json_pack).unwrap()).unwrap();
    let reference_file =
        args.iter().position(|a| a == "--reference").and_then(|i| args.get(i + 1)).map_or("reference_cisco_ios.jsonl", |s| s);
    let reference = fs::read_to_string(reference_dir.join(reference_file)).unwrap();

    let mut stats: BTreeMap<String, ClassStats> = BTreeMap::new();
    let mut value_mismatches: Vec<String> = Vec::new();
    let mut line_mismatches: Vec<String> = Vec::new();
    let mut verdict_mismatches: Vec<String> = Vec::new();
    let mut per_field: BTreeMap<String, usize> = BTreeMap::new();

    for record in reference.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()) {
        let file = record["file"].as_str().unwrap();
        let class = record["corpus_class"].as_str().unwrap().to_string();
        let s = stats.entry(class.clone()).or_default();
        s.configs += 1;

        let raw = fs::read(repo.join(file)).unwrap();
        let text = String::from_utf8_lossy(&raw);
        let parsed = statement::parse_for(&pack.platform, &text, &|_| {});

        if record.get("error").is_some() || parsed.is_err() {
            if record.get("error").is_some() && parsed.is_err() {
                s.error_agree += 1;
            } else {
                s.error_disagree += 1;
                verdict_mismatches.push(format!(
                    "[{class}] {file}: parse outcome differs (python error: {}, rust: {:?})",
                    record.get("error").map_or("none".into(), |e| e.to_string()),
                    parsed.as_ref().err()
                ));
            }
            continue;
        }
        let baseline = parsed.unwrap();

        for (field, expected) in record["observations"].as_object().unwrap() {
            let obs = &baseline[field.as_str()];
            let actual = json!({
                "detected": obs.detected(),
                "unsupported": obs.unsupported(),
                "value": obs.value(),
                "line_number": obs.line(),
            });
            s.field_total += 1;
            let same_value = ["detected", "unsupported", "value"].iter().all(|k| py_eq(&actual[*k], &expected[*k]));
            if same_value {
                s.field_agree += 1;
            } else {
                *per_field.entry(field.clone()).or_default() += 1;
                value_mismatches.push(format!("[{class}] {file} :: {field}\n    python {expected}\n    rust   {actual}"));
            }
            if actual["line_number"] != expected["line_number"] {
                s.line_disagree += 1;
                line_mismatches.push(format!(
                    "[{class}] {file} :: {field}: python L{} rust L{}",
                    expected["line_number"], actual["line_number"]
                ));
            }
        }

        let verdicts = eval::evaluate(&pack, &baseline).expect("evaluation error");
        let mut all_agree = true;
        for (rule, verdict) in pack.rules.iter().zip(&verdicts) {
            let expected = record["verdicts"][&rule.id].as_str().unwrap();
            s.verdict_total += 1;
            if expected == verdict.as_str() {
                s.verdict_agree += 1;
            } else {
                all_agree = false;
                verdict_mismatches.push(format!("[{class}] {file} :: {}: python {expected} rust {}", rule.id, verdict.as_str()));
            }
        }
        if all_agree {
            s.verdicts_all_agree += 1;
        }
    }

    println!("rule pack: {} v{} ({} rules)\n", pack.framework, pack.framework_version, pack.rules.len());
    println!("{:<16} {:>7} {:>16} {:>18} {:>18} {:>10} {:>12}", "class", "configs", "configs agree", "verdicts agree", "fields agree", "line diffs", "errors =/≠");
    let mut totals = ClassStats::default();
    for (class, s) in &stats {
        row(class, s);
        totals.configs += s.configs;
        totals.verdicts_all_agree += s.verdicts_all_agree;
        totals.verdict_total += s.verdict_total;
        totals.verdict_agree += s.verdict_agree;
        totals.field_total += s.field_total;
        totals.field_agree += s.field_agree;
        totals.line_disagree += s.line_disagree;
        totals.error_agree += s.error_agree;
        totals.error_disagree += s.error_disagree;
    }
    row("TOTAL", &totals);

    if let Some(path) = args.iter().position(|a| a == "--json").and_then(|i| args.get(i + 1)) {
        let class_json = |s: &ClassStats| {
            json!({
                "configs": s.configs, "configs_all_agree": s.verdicts_all_agree,
                "verdicts": s.verdict_total, "verdicts_agree": s.verdict_agree,
                "fields": s.field_total, "fields_agree": s.field_agree, "line_diffs": s.line_disagree,
                "errors_agree": s.error_agree, "errors_disagree": s.error_disagree,
            })
        };
        let classes: serde_json::Map<String, Value> = stats.iter().map(|(c, s)| (c.clone(), class_json(s))).collect();
        let out = json!({
            "reference": reference_file, "rulepack": rulepack_file, "rules": pack.rules.len(),
            "classes": classes, "total": class_json(&totals),
        });
        fs::write(path, serde_json::to_vec_pretty(&out).unwrap()).unwrap();
    }

    if !per_field.is_empty() {
        println!("\nvalue mismatches by field: {per_field:?}");
    }
    for (title, list) in [("VERDICT", &verdict_mismatches), ("VALUE", &value_mismatches), ("LINE", &line_mismatches)] {
        if !list.is_empty() {
            println!("\n{title} mismatches ({} total, showing {}):", list.len(), show.min(list.len()));
            for entry in list.iter().take(show) {
                println!("  {entry}");
            }
        }
    }
}

fn row(class: &str, s: &ClassStats) {
    let pct = |a: usize, b: usize| if b == 0 { 100.0 } else { 100.0 * a as f64 / b as f64 };
    let scored = s.configs - s.error_agree - s.error_disagree;
    println!(
        "{:<16} {:>7} {:>9} ({:>5.1}%) {:>9} ({:>6.2}%) {:>9} ({:>6.2}%) {:>10} {:>6}/{}",
        class,
        s.configs,
        s.verdicts_all_agree,
        pct(s.verdicts_all_agree, scored),
        s.verdict_agree,
        pct(s.verdict_agree, s.verdict_total),
        s.field_agree,
        pct(s.field_agree, s.field_total),
        s.line_disagree,
        s.error_agree,
        s.error_disagree
    );
}
