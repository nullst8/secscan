#[derive(Debug)]
#[allow(dead_code)] // remove after completion of project
pub enum Validity {
    Valid,
    Invalid,
    Unknown(String),
}

pub fn validate_github(token: &str) -> Validity {
    let auth = format!("Bearer {}", token);
    let result = ureq::get("https://api.github.com/user")
        .header("Authorization", &auth)
        .header("User-Agent", "secscan-edu")
        .call();

    match result {
        Ok(_resp) => Validity::Valid,
        Err(ureq::Error::StatusCode(401 | 403)) => Validity::Invalid,
        Err(ureq::Error::StatusCode(code)) => Validity::Unknown(format!("HTTP {}", code)),
        Err(e) => Validity::Unknown(e.to_string()),
    }
}
