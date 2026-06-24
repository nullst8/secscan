mod detectors;
use std::env;
use std::fs;

use regex::Regex;

fn main() {
    let path = env::args().nth(1).expect("usage: secretscan <file>");
    let contents = fs::read_to_string(&path).expect("could not read file");

    let rules = detectors::build_detectors();
    let token_re = Regex::new(r"[A-Za-z0-9+/=_-]{16,}").expect("bad regex");
    let context_re = detectors::context_heuristic_regex();

    for (i, line) in contents.lines().enumerate() {
        for (name, re) in &rules {
            if let Some(m) = re.find(line) {
                if !detectors::is_false_positive(m.as_str()) {
                    println!("line {}: [{}] -> {}", i + 1, name, m.as_str());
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
                println!("line {}: [{} {:.2}] -> {}", i + 1, reason, entropy, token);
            }
        }
    }
}
