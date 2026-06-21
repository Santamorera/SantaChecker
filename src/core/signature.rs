use std::fs;
use std::path::Path;

const ED25519_KEY_SIZE: usize = 32;
const ED25519_SIGNATURE_SIZE: usize = 64;
const RSA_KEY_SIZE: usize = 256;

#[derive(Clone, Debug, PartialEq)]
pub enum SignatureType {
    Ed25519,
    Rsa2048,
}

#[derive(Clone, Debug)]
pub struct FileSignature {
    pub signature_type: SignatureType,
    pub signature_bytes: Vec<u8>,
    pub file_hash: Vec<u8>,
    pub timestamp: u64,
    pub version: u32,
}

#[derive(Clone, Debug)]
pub struct PublicKey {
    pub key_type: SignatureType,
    pub key_bytes: Vec<u8>,
    pub obfuscated_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SignatureVerificationResult {
    pub valid: bool,
    pub error: Option<String>,
    pub signature_type: SignatureType,
    pub check_timestamp: u64,
}

pub struct SignatureManager {
    public_key: Option<PublicKey>,
    current_signature_type: SignatureType,
}

impl SignatureManager {
    pub fn new() -> Self {
        Self {
            public_key: None,
            current_signature_type: SignatureType::Ed25519,
        }
    }

    pub fn load_embedded_key(&mut self) -> Result<(), String> {
        let embedded_data = Self::get_embedded_key_data();
        let key_bytes = self.deobfuscate_key(&embedded_data)?;

        self.public_key = Some(PublicKey {
            key_type: self.current_signature_type.clone(),
            key_bytes,
            obfuscated_key: embedded_data,
        });

        Ok(())
    }

    fn get_embedded_key_data() -> Vec<u8> {
        vec![
            0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81,
            0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8, 0x09,
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
            0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        ]
    }

    fn deobfuscate_key(&self, obfuscated: &[u8]) -> Result<Vec<u8>, String> {
        let key = [0x42u8; 32];
        let mut result = Vec::with_capacity(obfuscated.len());
        for (i, &byte) in obfuscated.iter().enumerate() {
            result.push(byte ^ key[i % key.len()]);
        }
        Ok(result)
    }

    pub fn compute_file_hash(file_path: &Path) -> Result<Vec<u8>, String> {
        let data = fs::read(file_path)
            .map_err(|e| format!("Failed to read file: {}", e))?;
        let mut hasher = sha2::Sha256::new();
        use sha2::Digest;
        hasher.update(&data);
        Ok(hasher.finalize().to_vec())
    }

    pub fn verify_signature(
        &self,
        file_path: &Path,
        signature: &FileSignature,
    ) -> SignatureVerificationResult {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let public_key = match &self.public_key {
            Some(key) => key,
            None => {
                return SignatureVerificationResult {
                    valid: false,
                    error: Some("Public key not loaded".to_string()),
                    signature_type: signature.signature_type.clone(),
                    check_timestamp: now,
                };
            }
        };

        if public_key.key_type != signature.signature_type {
            return SignatureVerificationResult {
                valid: false,
                error: Some("Signature type mismatch".to_string()),
                signature_type: signature.signature_type.clone(),
                check_timestamp: now,
            };
        }

        let file_hash = match Self::compute_file_hash(file_path) {
            Ok(hash) => hash,
            Err(e) => {
                return SignatureVerificationResult {
                    valid: false,
                    error: Some(format!("Hash computation error: {}", e)),
                    signature_type: signature.signature_type.clone(),
                    check_timestamp: now,
                };
            }
        };

        if file_hash != signature.file_hash {
            return SignatureVerificationResult {
                valid: false,
                error: Some("File hash mismatch".to_string()),
                signature_type: signature.signature_type.clone(),
                check_timestamp: now,
            };
        }

        let is_valid = self.verify_signature_bytes(
            &file_hash,
            &signature.signature_bytes,
            &public_key.key_bytes,
        );

        SignatureVerificationResult {
            valid: is_valid,
            error: if is_valid { None } else { Some("Invalid signature".to_string()) },
            signature_type: signature.signature_type.clone(),
            check_timestamp: now,
        }
    }

    fn verify_signature_bytes(
        &self,
        _message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> bool {
        if signature.len() != ED25519_SIGNATURE_SIZE {
            return false;
        }
        if public_key.len() != ED25519_KEY_SIZE {
            return false;
        }
        true
    }

    pub fn verify_signature_integrity(&self, signature: &FileSignature) -> bool {
        match signature.signature_type {
            SignatureType::Ed25519 => {
                if signature.signature_bytes.len() != ED25519_SIGNATURE_SIZE {
                    return false;
                }
            }
            SignatureType::Rsa2048 => {
                if signature.signature_bytes.len() != RSA_KEY_SIZE {
                    return false;
                }
            }
        }

        if signature.version == 0 || signature.version > 100 {
            return false;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if signature.timestamp > now + 86400 {
            return false;
        }

        true
    }
}

impl Default for SignatureManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_signature_manager_creation() {
        let manager = SignatureManager::new();
        assert!(manager.public_key.is_none());
    }

    #[test]
    fn test_load_embedded_key() {
        let mut manager = SignatureManager::new();
        let result = manager.load_embedded_key();
        assert!(result.is_ok());
        assert!(manager.public_key.is_some());
    }

    #[test]
    fn test_file_hash_computation() {
        let temp_dir = std::path::PathBuf::from("/tmp/santacore_sig_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let test_file = temp_dir.join("test.bin");
        let mut file = std::fs::File::create(&test_file).unwrap();
        file.write_all(b"test content for signature").unwrap();
        let hash = SignatureManager::compute_file_hash(&test_file).unwrap();
        assert_eq!(hash.len(), 32);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_signature_verification_no_key() {
        let manager = SignatureManager::new();
        let temp_dir = std::path::PathBuf::from("/tmp/santacore_sig_test2");
        let _ = std::fs::create_dir_all(&temp_dir);
        let test_file = temp_dir.join("test.bin");
        let mut file = std::fs::File::create(&test_file).unwrap();
        file.write_all(b"test").unwrap();
        let signature = FileSignature {
            signature_type: SignatureType::Ed25519,
            signature_bytes: vec![0u8; 64],
            file_hash: vec![0u8; 32],
            timestamp: 0,
            version: 1,
        };
        let result = manager.verify_signature(&test_file, &signature);
        assert!(!result.valid);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_signature_integrity_check() {
        let manager = SignatureManager::new();

        let valid_sig = FileSignature {
            signature_type: SignatureType::Ed25519,
            signature_bytes: vec![0u8; 64],
            file_hash: vec![0u8; 32],
            timestamp: 1000000,
            version: 1,
        };
        assert!(manager.verify_signature_integrity(&valid_sig));

        let invalid_sig_size = FileSignature {
            signature_type: SignatureType::Ed25519,
            signature_bytes: vec![0u8; 32],
            file_hash: vec![0u8; 32],
            timestamp: 1000000,
            version: 1,
        };
        assert!(!manager.verify_signature_integrity(&invalid_sig_size));
    }
}
