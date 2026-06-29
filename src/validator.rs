use std::fmt;

#[derive(Debug)]
pub enum Validity {
    Valid,
    Invalid,
    Unknown(String),
}

impl fmt::Display for Validity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Validity::Valid => write!(f,"LIVE"),
            Validity::Invalid => write!(f,"dead"),
            Validity::Unknown(why) => write!(f,"unknown({})",why)
        }
    }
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
