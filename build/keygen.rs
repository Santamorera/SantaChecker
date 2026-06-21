use std::fs;
use std::path::Path;
use sha2::{Sha256, Digest};

pub struct KeyGenerator {
    master_key: Vec<u8>,
}

impl KeyGenerator {
    pub fn new() -> Self {
        let master_key = Self::derive_master_key();
        Self { master_key }
    }

    fn derive_master_key() -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(b"santacore_master_key_v1");
        hasher.finalize().to_vec()
    }

    pub fn generate_license_key(&self, hwid: &str, license_type: &str) -> Result<String, String> {
        let mut seed = Vec::new();
        seed.extend_from_slice(&self.master_key);
        seed.extend_from_slice(hwid.as_bytes());
        seed.extend_from_slice(license_type.as_bytes());

        let mut hasher = Sha256::new();
        hasher.update(&seed);
        let hash = hasher.finalize();

        let key_str = self.format_key(&hash[..16]);
        Ok(key_str)
    }

    fn format_key(&self, bytes: &[u8]) -> String {
        let hex: String = bytes.iter()
            .map(|b| format!("{:02X}", b))
            .collect();

        format!(
            "{}-{}-{}-{}",
            &hex[0..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..16]
        )
    }

    pub fn validate_key(&self, key: &str, hwid: &str, license_type: &str) -> bool {
        match self.generate_license_key(hwid, license_type) {
            Ok(expected) => key == expected,
            Err(_) => false,
        }
    }

    pub fn generate_trial_key(&self, hwid: &str) -> Result<String, String> {
        self.generate_license_key(hwid, "trial")
    }

    pub fn generate_full_key(&self, hwid: &str) -> Result<String, String> {
        self.generate_license_key(hwid, "full")
    }

    pub fn generate_unlimited_key(&self, hwid: &str) -> Result<String, String> {
        self.generate_license_key(hwid, "unlimited")
    }

    pub fn revoke_key(&self, key: &str) -> Result<(), String> {
        let mut revoked_path = std::env::current_dir()
            .map_err(|e| format!("Failed to get current dir: {}", e))?;
        revoked_path.push("revoked_keys.txt");

        let mut content = fs::read_to_string(&revoked_path).unwrap_or_default();
        content.push_str(key);
        content.push('\n');

        fs::write(&revoked_path, content)
            .map_err(|e| format!("Failed to write revoked keys: {}", e))?;

        Ok(())
    }

    pub fn is_key_revoked(&self, key: &str) -> bool {
        let mut revoked_path = std::env::current_dir().ok()
            .unwrap_or_default();
        revoked_path.push("revoked_keys.txt");

        if let Ok(content) = fs::read_to_string(revoked_path) {
            content.lines().any(|line| line.trim() == key)
        } else {
            false
        }
    }
}

impl Default for KeyGenerator {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_keygen() {
    let keygen = KeyGenerator::new();

    println!("[KeyGen] SantaCore License Key Generator");
    println!("[KeyGen] Enter HWID:");
    let mut hwid = String::new();
    std::io::stdin().read_line(&mut hwid).unwrap();
    let hwid = hwid.trim();

    match keygen.generate_full_key(hwid) {
        Ok(key) => {
            println!("[KeyGen] Generated Full License Key: {}", key);
        }
        Err(e) => {
            eprintln!("[KeyGen] Error: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_creation() {
        let keygen = KeyGenerator::new();
        assert!(!keygen.master_key.is_empty());
    }

    #[test]
    fn test_key_generation() {
        let keygen = KeyGenerator::new();
        let key = keygen.generate_license_key("test-hwid", "full").unwrap();
        assert!(KeyGenerator::validate_key_format(&key));
    }

    #[test]
    fn test_key_validation() {
        let keygen = KeyGenerator::new();
        let key = keygen.generate_license_key("test-hwid", "full").unwrap();
        assert!(keygen.validate_key(&key, "test-hwid", "full"));
        assert!(!keygen.validate_key(&key, "other-hwid", "full"));
    }

    #[test]
    fn test_trial_key_generation() {
        let keygen = KeyGenerator::new();
        let key = keygen.generate_trial_key("test-hwid").unwrap();
        assert!(!key.is_empty());
    }

    fn validate_key_format(key: &str) -> bool {
        let parts: Vec<&str> = key.split('-').collect();
        parts.len() == 4 && parts.iter().all(|p| p.len() == 4)
    }
}
