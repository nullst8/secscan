mod detectors;
mod finding;
mod scanner;
mod validator;

use clap::Parser;
use finding::Finding;
use ignore::Walk;
use regex::Regex;
use scanner::scan_file;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Serialize)]
struct JsonFinding {
    fingerprint: String,
    path: String,
    line: usize,
    rule: String,
    secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    validity: Option<String>,
}

#[derive(Parser)]
#[command(name = "secscan")]
struct Args {
    path: String,

    #[arg(long, default_value_t = 4.5)]
    min_entropy: f64,

    #[arg(long)]
    no_redact: bool,

    #[arg(long)]
    validate: bool,

    #[arg(long)]
    json: bool,
}

fn load_allowlist(path: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(contents) = std::fs::read_to_string(path) {
        for line in contents.lines() {
            let line = line.trim();

            if !line.is_empty() && !line.starts_with('#') {
                set.insert(line.to_string());
            }
        }
    }
    set
}

fn main() {
    let args = Args::parse();

    let rules = detectors::build_detectors();
    let token_re = Regex::new(r"[A-Za-z0-9+/=_-]{16,}").expect("bad regex");
    let context_re = detectors::context_heuristic_regex();

    let allow = load_allowlist(".secretscanignore");

    let mut findings: Vec<Finding> = Vec::new();

    for result in Walk::new(&args.path) {
        let entry = match result {
            Ok(e) => e,
            Err(_) => continue,
        };

        if entry.path().is_file() {
            let path = entry.path().to_string_lossy().to_string();

            findings.extend(scan_file(
                &path,
                &rules,
                &token_re,
                &context_re,
                args.min_entropy,
            ));
        }
    }

    let findings_new = finding::dedupe(findings);
    let findings_new: Vec<Finding> = findings_new
        .into_iter()
        .filter(|f| !allow.contains(&f.fingerprint()))
        .collect();

    let mut results: Vec<(Finding, Option<validator::Validity>)> = findings_new
        .into_iter()
        .map(|f| {
            let v = if args.validate {
                Some(if f.rule == "Github Token" {
                    validator::validate_github(&f.secret)
                } else if f.rule == "Stripe Key" {
                    validator::validate_stripe(&f.secret)
                } else {
                    validator::Validity::Unknown("no validator for this rule".to_string())
                })
            } else {
                None
            };
            (f, v)
        })
        .collect();

    results.sort_by_key(|(_, v)| match v {
        Some(validator::Validity::Valid) => 0,
        Some(validator::Validity::Unknown(_)) => 1,
        Some(validator::Validity::Invalid) => 2,
        None => 3,
    });

    if args.json {
        let out: Vec<JsonFinding> = results
            .iter()
            .map(|(f, v)| JsonFinding {
                fingerprint: f.fingerprint(),
                path: f.path.clone(),
                line: f.line,
                rule: f.rule.clone(),
                secret: if args.no_redact {
                    f.secret.clone()
                } else {
                    f.redacted()
                },
                validity: v.as_ref().map(|val| val.to_string()),
            })
            .collect();

        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        for (f, v) in &results {
            let shown = if args.no_redact {
                f.secret.clone()
            } else {
                f.redacted()
            };

            match v {
                Some(val) => println!("{}:{} [{}] {} -> {}", f.path, f.line, f.rule, val, shown),
                None => println!("{}:{} [{}] -> {}", f.path, f.line, f.rule, shown),
            }
        }
    }
    println!("\n{} findings(s).\n", results.len());
}
