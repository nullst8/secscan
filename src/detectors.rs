use regex::Regex;
use std::collections::HashMap;

pub fn build_detectors() -> Vec<(String, Regex)> {
    vec![
        (
            "AWS Access Key".to_string(),
            Regex::new(r"AKIA[0-9A-Z]{16}").expect("bad regex"),
        ),
        (
            "Github Token".to_string(),
            Regex::new(r"gh[pousr]_[0-9A-Za-z]{36,}").expect("bad regex"),
        ),
        (
            "Stripe Key".to_string(),
            Regex::new(r"sk_live_[0-9A-Za-z]{24}").expect("bad regex"),
        ),
    ]
}

pub fn shanon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        let count = counts.entry(c).or_insert(0);
        *count += 1;
    }

    let len = s.chars().count() as f64;
    let mut entropy = 0.0;
    for &count in counts.values() {
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

pub fn context_heuristic_regex() -> Regex {
    Regex::new(r"(?i)\b(api[_-]?key|secret|token|password|passwd|auth|credential|access[_-]?key|private[_-]?key|bearer|key)\b")
        .expect("bad context regex")
}

pub fn entropy_threshold(line: &str, context_re: &Regex, strict: f64) -> f64 {
    if context_re.is_match(line) {
        strict - 1.0
    } else {
        strict
    }
}

pub fn is_false_positive(token: &str) -> bool {
    let lower = token.to_lowercase();
    let placeholders = [
        "example",
        "sample",
        "dummy",
        "test",
        "placeholder",
        "changeme",
        "xxxx",
        "your",
    ];

    if placeholders.iter().any(|p| lower.contains(p)) {
        return true;
    }

    let hex_only: String = token.chars().filter(|c| *c != '-').collect();
    let all_hex = !hex_only.is_empty() && hex_only.chars().all(|c| c.is_ascii_hexdigit());
    let len = hex_only.len();
    if all_hex && (len == 32 || len == 40 || len == 64) {
        return true;
    }

    false
}
