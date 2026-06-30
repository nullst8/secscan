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

fn longest_sequential_run(s: &str) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let mut longest = 1usize;
    let mut current = 1usize;

    for i in 1..chars.len() {
        let diff = chars[i] as i32 - chars[i - 1] as i32;
        if diff == 1 || diff == -1 {
            current += 1;
            if current > longest {
                longest = current;
            }
        } else {
            current = 1;
        }
    }
    longest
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
    if longest_sequential_run(token) >= 20 {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_repeated_char_is_zero() {
        assert_eq!(shanon_entropy("aaaaaaaaaaaaa"), 0.0);
    }

    #[test]
    fn entropy_of_empty_is_zero() {
        assert_eq!(shanon_entropy(""), 0.0);
    }

    #[test]
    fn entropy_of_random_string_is_high() {
        let e = shanon_entropy("Hq7Zx2Vn9Kp4Wm6Rt3Yb8Lc5Df1Gj0Es");
        assert!(e > 4.0, "expected entropy > 4.0, got {}", e);
    }

    #[test]
    fn suppresses_uuids_and_hashes() {
        assert!(is_false_positive("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_false_positive("5d41402abc4b2a76b9719d911017c592"));
    }

    #[test]
    fn suppresses_placeholders_and_sequences() {
        assert!(is_false_positive("AKIAEXAMPLEKEY12345X"));
        assert!(is_false_positive(
            "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
        ));
    }

    #[test]
    fn keeps_real_looking_secrets() {
        assert!(!is_false_positive("Hq7Zx2Vn9Kp4Wm6Rt3Yb8Lc5Df1Gj0Es"));
        assert!(!is_false_positive("9mK2pQx7vL4nR8wT3yB6cH1jD5fG0eA"));
    }

    #[test]
    fn github_regex_matches_realistic_token() {
        let rules = build_detectors();
        let gh = rules
            .iter()
            .find(|(name, _)| name.as_str() == "Github Token")
            .unwrap();
        assert!(gh.1.is_match("ghp_0123456789abcdefghijklmnopqrstuvwxyz"))
    }

    #[test]
    fn aws_regex_matches_key_containing_zero() {
        let rules = build_detectors();
        let aws = rules
            .iter()
            .find(|(name, _)| name.as_str() == "AWS Access Key")
            .unwrap();
        assert!(aws.1.is_match("AKIA0KZ7QF9PLM2WX8VT"));
    }
}
