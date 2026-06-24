#[derive(Debug,Clone)]

pub struct Finding {
    pub line: usize,
    pub rule: String,
    pub secret: String,
}

pub fn dedupe(findings: Vec<Finding>) -> Vec<Finding> {
    let mut unique: Vec<Finding> =Vec::new();
    for f in findings {
        let already_seen=unique.iter().any(|u| u.line==f.line&&u.secret==f.secret);
        if !already_seen {
            unique.push(f);
        }
    }

    unique
}