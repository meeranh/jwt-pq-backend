use crate::crypto::{CryptoError, JWTSigner, Result};
use crate::jwt::Algorithm;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _, SignedMessage as _};

pub enum DilithiumVariant {
    Dilithium2,
    Dilithium3,
    Dilithium5,
}

pub struct MLDSASigner {
    algorithm: Algorithm,
    variant: DilithiumVariant,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl MLDSASigner {
    pub fn new(algorithm: Algorithm) -> Result<Self> {
        let (variant, public_key, secret_key) = match algorithm {
            Algorithm::MLDSA44 => {
                let (pk, sk) = pqcrypto_dilithium::dilithium2::keypair();
                (DilithiumVariant::Dilithium2, pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            Algorithm::MLDSA65 => {
                let (pk, sk) = pqcrypto_dilithium::dilithium3::keypair();
                (DilithiumVariant::Dilithium3, pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            Algorithm::MLDSA87 => {
                let (pk, sk) = pqcrypto_dilithium::dilithium5::keypair();
                (DilithiumVariant::Dilithium5, pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            _ => return Err(CryptoError::KeyGenerationError(
                "Invalid algorithm for ML-DSA".to_string(),
            )),
        };
        
        Ok(Self {
            algorithm,
            variant,
            public_key,
            secret_key,
        })
    }
}

impl JWTSigner for MLDSASigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self.variant {
            DilithiumVariant::Dilithium2 => {
                let sk = pqcrypto_dilithium::dilithium2::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| CryptoError::SigningError("Invalid secret key".to_string()))?;
                let signed_msg = pqcrypto_dilithium::dilithium2::sign(message, &sk);
                // Extract just the signature part (skip the message)
                let sig_bytes = signed_msg.as_bytes();
                Ok(sig_bytes[message.len()..].to_vec())
            }
            DilithiumVariant::Dilithium3 => {
                let sk = pqcrypto_dilithium::dilithium3::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| CryptoError::SigningError("Invalid secret key".to_string()))?;
                let signed_msg = pqcrypto_dilithium::dilithium3::sign(message, &sk);
                let sig_bytes = signed_msg.as_bytes();
                Ok(sig_bytes[message.len()..].to_vec())
            }
            DilithiumVariant::Dilithium5 => {
                let sk = pqcrypto_dilithium::dilithium5::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| CryptoError::SigningError("Invalid secret key".to_string()))?;
                let signed_msg = pqcrypto_dilithium::dilithium5::sign(message, &sk);
                let sig_bytes = signed_msg.as_bytes();
                Ok(sig_bytes[message.len()..].to_vec())
            }
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool> {
        // Reconstruct the signed message (message + signature)
        let mut signed_msg = message.to_vec();
        signed_msg.extend_from_slice(signature);
        
        match self.variant {
            DilithiumVariant::Dilithium2 => {
                let pk = pqcrypto_dilithium::dilithium2::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::VerificationError("Invalid public key".to_string()))?;
                let sm = pqcrypto_dilithium::dilithium2::SignedMessage::from_bytes(&signed_msg)
                    .map_err(|_| CryptoError::VerificationError("Invalid signature".to_string()))?;
                pqcrypto_dilithium::dilithium2::open(&sm, &pk)
                    .map(|_| true)
                    .map_err(|_| CryptoError::VerificationError("Verification failed".to_string()))
            }
            DilithiumVariant::Dilithium3 => {
                let pk = pqcrypto_dilithium::dilithium3::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::VerificationError("Invalid public key".to_string()))?;
                let sm = pqcrypto_dilithium::dilithium3::SignedMessage::from_bytes(&signed_msg)
                    .map_err(|_| CryptoError::VerificationError("Invalid signature".to_string()))?;
                pqcrypto_dilithium::dilithium3::open(&sm, &pk)
                    .map(|_| true)
                    .map_err(|_| CryptoError::VerificationError("Verification failed".to_string()))
            }
            DilithiumVariant::Dilithium5 => {
                let pk = pqcrypto_dilithium::dilithium5::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::VerificationError("Invalid public key".to_string()))?;
                let sm = pqcrypto_dilithium::dilithium5::SignedMessage::from_bytes(&signed_msg)
                    .map_err(|_| CryptoError::VerificationError("Invalid signature".to_string()))?;
                pqcrypto_dilithium::dilithium5::open(&sm, &pk)
                    .map(|_| true)
                    .map_err(|_| CryptoError::VerificationError("Verification failed".to_string()))
            }
        }
    }

    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn public_key_size(&self) -> usize {
        self.public_key.len()
    }

    fn private_key_size(&self) -> usize {
        self.secret_key.len()
    }

    fn signature_size(&self) -> usize {
        match self.variant {
            DilithiumVariant::Dilithium2 => 2420,
            DilithiumVariant::Dilithium3 => 3293,
            DilithiumVariant::Dilithium5 => 4595,
        }
    }
}

