pub mod builder;

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JWT {
    pub header: Header,
    pub payload: Claims,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub alg: Algorithm,
    pub typ: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    RS256,
    RS512,
    #[serde(rename = "ML-DSA-44")]
    MLDSA44,
    #[serde(rename = "ML-DSA-65")]
    MLDSA65,
    #[serde(rename = "ML-DSA-87")]
    MLDSA87,
    #[serde(rename = "Falcon-512")]
    Falcon512,
    #[serde(rename = "Falcon-1024")]
    Falcon1024,
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Algorithm::RS256 => write!(f, "RS256"),
            Algorithm::RS512 => write!(f, "RS512"),
            Algorithm::MLDSA44 => write!(f, "ML-DSA-44"),
            Algorithm::MLDSA65 => write!(f, "ML-DSA-65"),
            Algorithm::MLDSA87 => write!(f, "ML-DSA-87"),
            Algorithm::Falcon512 => write!(f, "Falcon-512"),
            Algorithm::Falcon1024 => write!(f, "Falcon-1024"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: Option<i64>,
    pub iat: Option<i64>,
    pub nbf: Option<i64>,
    pub iss: Option<String>,
    pub aud: Option<String>,
    #[serde(flatten)]
    pub custom: serde_json::Value,
}

impl Default for Claims {
    fn default() -> Self {
        Self {
            sub: "test-subject".to_string(),
            exp: None,
            iat: Some(chrono::Utc::now().timestamp()),
            nbf: None,
            iss: Some("jwt-pq-benchmark".to_string()),
            aud: None,
            custom: serde_json::json!({}),
        }
    }
}
