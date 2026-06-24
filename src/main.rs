mod detectors;
mod finding;

use clap::Parser;
use finding::Finding;
use regex::Regex;
use std::fs;

#[derive(Parser)]
#[command(name = "secscan")]
struct Args {
    path: String,

    #[arg(long, default_value_t = 4.5)]
    min_entropy: f64,

    #[arg(long)]
    no_redact: bool,
}

fn main() {
    let args = Args::parse();
    let contents = fs::read_to_string(&args.path).expect("could not read file");

    let rules = detectors::build_detectors();
    let token_re = Regex::new(r"[A-Za-z0-9+/=_-]{16,}").expect("bad regex");
    let context_re = detectors::context_heuristic_regex();

    let mut findings: Vec<Finding> = Vec::new();

    for (i, line) in contents.lines().enumerate() {
        for (name, re) in &rules {
            if let Some(m) = re.find(line) {
                if !detectors::is_false_positive(m.as_str()) {
                    findings.push(Finding {
                        line: i + 1,
                        rule: name.clone(),
                        secret: m.as_str().to_string(),
                    });
                }
            }
        }

        let threshold = detectors::entropy_threshold(line, &context_re, args.min_entropy);
        for m in token_re.find_iter(line) {
            let token = m.as_str();
            if detectors::is_false_positive(m.as_str()) {
                continue;
            }
            let entropy = detectors::shanon_entropy(token);
            if entropy >= threshold {
                let reason = if entropy >= args.min_entropy {
                    "high entropy"
                } else {
                    "entropy and context"
                };

                findings.push(Finding {
                    line: i + 1,
                    rule: reason.to_string(),
                    secret: token.to_string(),
                });
            }
        }
    }

    let findings_new = finding::dedupe(findings);

    for f in &findings_new {
        let shown = if args.no_redact {
            f.secret.clone()
        } else {
            f.redacted()
        };

        println!("line {}: [{}] -> {}", f.line, f.rule, shown);
    }
    println!("\n{} findings(s).\n", findings_new.len());
}
