use crate::detectors;
use crate::finding::Finding;
use regex::Regex;
use std::fs;

pub fn scan_file(
    path: &str,
    rules: &[(String, Regex)],
    token_re: &Regex,
    context_re: &Regex,
    min_entropy: f64,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return findings,
    };

    for (i, line) in contents.lines().enumerate() {
        for (name, re) in rules {
            if let Some(m) = re.find(line) {
                if !detectors::is_false_positive(m.as_str()) {
                    findings.push(Finding {
                        path: path.to_string(),
                        line: i + 1,
                        rule: name.clone(),
                        secret: m.as_str().to_string(),
                    });
                }
            }
        }

        let threshold = detectors::entropy_threshold(line, context_re, min_entropy);
        for m in token_re.find_iter(line) {
            let token = m.as_str();
            if detectors::is_false_positive(token) {
                continue;
            }
            let entropy = detectors::shanon_entropy(token);
            if entropy >= threshold {
                let reason = if entropy >= min_entropy {
                    "high entropy"
                } else {
                    "entropy and context"
                };

                findings.push(Finding {
                    path: path.to_string(),
                    line: i + 1,
                    rule: reason.to_string(),
                    secret: token.to_string(),
                });
            }
        }
    }

    findings
}
