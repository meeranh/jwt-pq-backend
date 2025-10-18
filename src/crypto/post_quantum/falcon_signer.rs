use crate::crypto::{CryptoError, JWTSigner, Result};
use crate::jwt::Algorithm;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _, SignedMessage as _};

pub enum FalconVariant {
    Falcon512,
    Falcon1024,
}

pub struct FalconSigner {
    algorithm: Algorithm,
    variant: FalconVariant,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl FalconSigner {
    pub fn new(algorithm: Algorithm) -> Result<Self> {
        let (variant, public_key, secret_key) = match algorithm {
            Algorithm::Falcon512 => {
                let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
                (FalconVariant::Falcon512, pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            Algorithm::Falcon1024 => {
                let (pk, sk) = pqcrypto_falcon::falcon1024::keypair();
                (FalconVariant::Falcon1024, pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            _ => return Err(CryptoError::KeyGenerationError(
                "Invalid algorithm for Falcon".to_string(),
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

impl JWTSigner for FalconSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self.variant {
            FalconVariant::Falcon512 => {
                let sk = pqcrypto_falcon::falcon512::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| CryptoError::SigningError("Invalid Falcon-512 secret key".to_string()))?;
                let signed_msg = pqcrypto_falcon::falcon512::sign(message, &sk);
                // Extract just the signature part (skip the message)
                let sig_bytes = signed_msg.as_bytes();
                Ok(sig_bytes[message.len()..].to_vec())
            }
            FalconVariant::Falcon1024 => {
                let sk = pqcrypto_falcon::falcon1024::SecretKey::from_bytes(&self.secret_key)
                    .map_err(|_| CryptoError::SigningError("Invalid Falcon-1024 secret key".to_string()))?;
                let signed_msg = pqcrypto_falcon::falcon1024::sign(message, &sk);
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
            FalconVariant::Falcon512 => {
                let pk = pqcrypto_falcon::falcon512::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::VerificationError("Invalid Falcon-512 public key".to_string()))?;
                let sm = pqcrypto_falcon::falcon512::SignedMessage::from_bytes(&signed_msg)
                    .map_err(|_| CryptoError::VerificationError("Invalid Falcon-512 signature".to_string()))?;
                pqcrypto_falcon::falcon512::open(&sm, &pk)
                    .map(|_| true)
                    .map_err(|_| CryptoError::VerificationError("Falcon-512 verification failed".to_string()))
            }
            FalconVariant::Falcon1024 => {
                let pk = pqcrypto_falcon::falcon1024::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::VerificationError("Invalid Falcon-1024 public key".to_string()))?;
                let sm = pqcrypto_falcon::falcon1024::SignedMessage::from_bytes(&signed_msg)
                    .map_err(|_| CryptoError::VerificationError("Invalid Falcon-1024 signature".to_string()))?;
                pqcrypto_falcon::falcon1024::open(&sm, &pk)
                    .map(|_| true)
                    .map_err(|_| CryptoError::VerificationError("Falcon-1024 verification failed".to_string()))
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
            FalconVariant::Falcon512 => 690,   // Falcon-512 signature size
            FalconVariant::Falcon1024 => 1330, // Falcon-1024 signature size
        }
    }
}
