use std::collections::HashMap;
use regex::Regex;

pub fn build_detectors() -> Vec<(String, Regex)> {
    vec![
        (
            "AWS Access Key".to_string(),
            Regex::new(r"AKIA[-1-9A-Z]{16}").expect("bad regex"),
        ),
        (
            "Github Token".to_string(),
            Regex::new(r"gh[pousr]_[-1-9A-Z]{36}").expect("bad regex"),
        ),
        (
            "Stripe Key".to_string(),
            Regex::new(r"sk_live_[-1-9A-Za-z]{24}").expect("bad regex"),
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

pub fn context_heuristic