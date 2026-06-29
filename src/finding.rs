use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Debug, Clone)]

pub struct Finding {
    pub path: String,
    pub line: usize,
    pub rule: String,
    pub secret: String,
}

impl Finding {
    pub fn redacted(&self) -> String {
        let chars: Vec<char> = self.secret.chars().collect();
        let n = chars.len();
        if n <= 8 {
            return format!("{}***", chars[0]);
        }

        let first: String = chars[..4].iter().collect();
        let last: String = chars[n - 4..].iter().collect();
        format!("{}...{} ({} chars)", first, last, n)
    }

    pub fn fingerprint(&self) -> String {
        let mut hasher=DefaultHasher::new();
        self.path.hash(&mut hasher);
        self.secret.hash(&mut hasher);
        format!("{:016x}",hasher.finish())
    }
}

pub fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut unique: Vec<Finding> = Vec::new();
    for f in findings {
        let already_seen = unique
            .iter()
            .any(|u| u.line == f.line && u.secret == f.secret);
        if !already_seen {
            unique.push(f);
        }
    }

    unique
}
