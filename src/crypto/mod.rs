use crate::jwt::Algorithm;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Signing failed: {0}")]
    SigningError(String),
    #[error("Verification failed: {0}")]
    VerificationError(String),
    #[error("Key generation failed: {0}")]
    KeyGenerationError(String),
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

pub trait JWTSigner: Send + Sync {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool>;
    fn algorithm(&self) -> Algorithm;
    fn public_key_size(&self) -> usize;
    fn private_key_size(&self) -> usize;
    fn signature_size(&self) -> usize;
}

pub mod classical;
pub mod post_quantum;  // Uncomment this line
