mod detectors;
mod finding;
mod scanner;

use clap::Parser;
use finding::Finding;
use ignore::Walk;
use regex::Regex;
use scanner::scan_file;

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

    let rules = detectors::build_detectors();
    let token_re = Regex::new(r"[A-Za-z0-9+/=_-]{16,}").expect("bad regex");
    let context_re = detectors::context_heuristic_regex();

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
    for f in &findings_new {
        let shown = if args.no_redact {
            f.secret.clone()
        } else {
            f.redacted()
        };

        println!("{}:{} [{}] -> {}",f.path, f.line, f.rule, shown);
    }
    println!("\n{} findings(s).\n", findings_new.len());
}
