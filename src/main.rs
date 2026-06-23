mod detectors;
use std::env;
use std::fs;

use regex::Regex;

fn main() {
    let path = env::args().nth(1).expect("usage: secretscan <file>");
    let contents = fs::read_to_string(&path).expect("could not read file");

    let rules = detectors::build_detectors();
    let token_re = Regex::new(r"[A-Za-z0-9+/=_-]{16,}").expect("bad regex");
    let entropy_threshold = 4.0;

    for (i, line) in contents.lines().enumerate() {
        for (name, re) in &rules {
            if let Some(m) = re.find(line) {
                println!("line {}: [{}] -> {}", i + 1, name, m.as_str());
            }
        }

        for m in token_re.find_iter(line) {
            let token = m.as_str();
            let entropy = detectors::shanon_entropy(token);
            if entropy >= entropy_threshold {
                println!("line {}: [high-entropy {:.2}] -> {}", i + 1, entropy, token);
            }
        }
    }
}
