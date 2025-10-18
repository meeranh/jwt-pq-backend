use crate::crypto::{CryptoError, JWTSigner, Result};
use crate::jwt::Algorithm;
use rsa::pkcs1v15::{SigningKey, VerifyingKey};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::signature::{Signer, Verifier, SignatureEncoding};
use rsa::{RsaPrivateKey, RsaPublicKey};
use rsa::traits::PublicKeyParts;
use sha2::{Sha256, Sha512};

pub struct RSASigner {
    algorithm: Algorithm,
    private_key: RsaPrivateKey,
    public_key: RsaPublicKey,
}

impl RSASigner {
    pub fn new(algorithm: Algorithm, key_size: usize) -> Result<Self> {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, key_size)
            .map_err(|e| CryptoError::KeyGenerationError(e.to_string()))?;
        let public_key = RsaPublicKey::from(&private_key);

        Ok(Self {
            algorithm,
            private_key,
            public_key,
        })
    }

    pub fn new_with_keys(
        algorithm: Algorithm,
        private_key: RsaPrivateKey,
        public_key: RsaPublicKey,
    ) -> Self {
        Self {
            algorithm,
            private_key,
            public_key,
        }
    }
}

impl JWTSigner for RSASigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self.algorithm {
            Algorithm::RS256 => {
                let signing_key = SigningKey::<Sha256>::new(self.private_key.clone());
                let signature = signing_key.sign(message);
                Ok(signature.to_vec())
            }
            Algorithm::RS512 => {
                let signing_key = SigningKey::<Sha512>::new(self.private_key.clone());
                let signature = signing_key.sign(message);
                Ok(signature.to_vec())
            }
            _ => Err(CryptoError::SigningError("Invalid algorithm for RSA".to_string())),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool> {
        match self.algorithm {
            Algorithm::RS256 => {
                let verifying_key = VerifyingKey::<Sha256>::new(self.public_key.clone());
                let signature = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|e| CryptoError::VerificationError(e.to_string()))?;
                verifying_key
                    .verify(message, &signature)
                    .map(|_| true)
                    .or(Ok(false))
            }
            Algorithm::RS512 => {
                let verifying_key = VerifyingKey::<Sha512>::new(self.public_key.clone());
                let signature = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|e| CryptoError::VerificationError(e.to_string()))?;
                verifying_key
                    .verify(message, &signature)
                    .map(|_| true)
                    .or(Ok(false))
            }
            _ => Err(CryptoError::VerificationError(
                "Invalid algorithm for RSA".to_string(),
            )),
        }
    }

    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn public_key_size(&self) -> usize {
        self.public_key
            .to_public_key_der()
            .map(|der| der.as_bytes().len())
            .unwrap_or(0)
    }

    fn private_key_size(&self) -> usize {
        self.private_key
            .to_pkcs8_der()
            .map(|der| der.as_bytes().len())
            .unwrap_or(0)
    }

    fn signature_size(&self) -> usize {
        match self.algorithm {
            Algorithm::RS256 | Algorithm::RS512 => self.private_key.size(),
            _ => 0,
        }
    }
}

