use crate::crypto::JWTSigner;
use crate::jwt::{Claims, Header, Algorithm};
use base64::{Engine as _, engine::general_purpose};
use serde_json;
use anyhow::Result;

pub struct JWTBuilder {
    header: Header,
    claims: Claims,
}

impl JWTBuilder {
    pub fn new(algorithm: Algorithm) -> Self {
        Self {
            header: Header {
                alg: algorithm,
                typ: "JWT".to_string(),
            },
            claims: Claims::default(),
        }
    }

    pub fn with_claims(mut self, claims: Claims) -> Self {
        self.claims = claims;
        self
    }

    pub fn build(&self, signer: &dyn JWTSigner) -> Result<String> {
        // Encode header
        let header_json = serde_json::to_string(&self.header)?;
        let header_b64 = general_purpose::URL_SAFE_NO_PAD
            .encode(header_json.as_bytes());

        // Encode payload
        let payload_json = serde_json::to_string(&self.claims)?;
        let payload_b64 = general_purpose::URL_SAFE_NO_PAD
            .encode(payload_json.as_bytes());

        // Create signing input
        let signing_input = format!("{}.{}", header_b64, payload_b64);

        // Sign
        let signature = signer.sign(signing_input.as_bytes())?;
        let signature_b64 = general_purpose::URL_SAFE_NO_PAD
            .encode(&signature);

        // Combine into JWT
        Ok(format!("{}.{}", signing_input, signature_b64))
    }

    pub fn verify(token: &str, signer: &dyn JWTSigner) -> Result<bool> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Ok(false);
        }

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let signature = general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])?;

        Ok(signer.verify(signing_input.as_bytes(), &signature)?)
    }
}

