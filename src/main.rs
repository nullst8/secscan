mod detectors;
mod finding;

use finding::Finding;
use regex::Regex;
use std::env;
use std::fs;

fn main() {
    let path = env::args().nth(1).expect("usage: secretscan <file>");
    let contents = fs::read_to_string(&path).expect("could not read file");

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

        let threshold = detectors::entropy_threshold(line, &context_re);
        for m in token_re.find_iter(line) {
            let token = m.as_str();
            if detectors::is_false_positive(m.as_str()) {
                continue;
            }
            let entropy = detectors::shanon_entropy(token);
            if entropy >= threshold {
                let reason = if entropy >= detectors::BAR_WITHOUT_CONTEXT {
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

    let findings_new=finding::dedupe(findings);

    for f in &findings_new {
        println!("line {}: [{}] -> {}",f.line,f.rule,f.secret);
    }
    println!("\n{} findings(s).\n", findings_new.len());
}
