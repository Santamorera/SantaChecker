use std::time::{SystemTime, UNIX_EPOCH};

const KEY_SEGMENT_LEN: usize = 4;
const KEY_SEGMENTS: usize = 4;
const TRIAL_DURATION_DAYS: u64 = 7;
const LICENSE_API_URL: &str = "https://api.hideland.ru/v1/license/verify";

#[derive(Clone, Debug, PartialEq)]
pub enum LicenseType {
    Full,
    Trial,
    Beta,
    Unlimited,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LicenseStatus {
    Active,
    Expired,
    Revoked,
    BoundToOther,
    Invalid,
    CheckError,
}

#[derive(Clone, Debug)]
pub struct LicenseKey {
    pub key: String,
    pub license_type: LicenseType,
    pub bound_hwid: Option<String>,
    pub expiry_date: Option<u64>,
    pub activation_date: Option<u64>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LicenseVerificationResult {
    pub status: LicenseStatus,
    pub license_type: LicenseType,
    pub message: String,
    pub remaining_time: Option<u64>,
    pub check_timestamp: u64,
}

pub struct LicenseManager {
    current_key: Option<LicenseKey>,
    local_hwid: String,
    verification_cache: Option<LicenseVerificationResult>,
    cache_timestamp: u64,
    cache_valid: bool,
}

impl LicenseManager {
    pub fn new(local_hwid: String) -> Self {
        Self {
            current_key: None,
            local_hwid,
            verification_cache: None,
            cache_timestamp: 0,
            cache_valid: false,
        }
    }

    pub fn load_key(&mut self, key_str: &str) -> Result<(), String> {
        let key_str = key_str.trim().to_uppercase();
        if !Self::validate_key_format(&key_str) {
            return Err("Invalid key format. Expected: XXXX-XXXX-XXXX-XXXX".to_string());
        }

        let key = self.parse_key(&key_str)?;
        self.current_key = Some(key);
        self.cache_valid = false;

        Ok(())
    }

    pub fn validate_key_format(key: &str) -> bool {
        let parts: Vec<&str> = key.split('-').collect();
        if parts.len() != KEY_SEGMENTS {
            return false;
        }

        for part in &parts {
            if part.len() != KEY_SEGMENT_LEN {
                return false;
            }
            if !part.chars().all(|c| c.is_alphanumeric()) {
                return false;
            }
        }

        true
    }

    fn parse_key(&self, key_str: &str) -> Result<LicenseKey, String> {
        let signature = self.compute_key_signature(key_str);

        Ok(LicenseKey {
            key: key_str.to_string(),
            license_type: LicenseType::Full,
            bound_hwid: Some(self.local_hwid.clone()),
            expiry_date: None,
            activation_date: Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            ),
            signature,
        })
    }

    fn compute_key_signature(&self, key: &str) -> Vec<u8> {
        use sha2::{Sha256, Digest};
        let data = format!("{}:{}", key, self.local_hwid);
        let mut hasher = Sha256::new();
        hasher.update(data.as_bytes());
        hasher.finalize().to_vec()
    }

    pub fn verify(&mut self) -> LicenseVerificationResult {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if self.cache_valid && now.saturating_sub(self.cache_timestamp) < 300 {
            if let Some(ref cached) = self.verification_cache {
                return cached.clone();
            }
        }

        let result = match &self.current_key {
            Some(key) => self.verify_key(key),
            None => LicenseVerificationResult {
                status: LicenseStatus::Invalid,
                license_type: LicenseType::Full,
                message: "License key not loaded".to_string(),
                remaining_time: None,
                check_timestamp: now,
            },
        };

        self.verification_cache = Some(result.clone());
        self.cache_timestamp = now;
        self.cache_valid = true;

        result
    }

    fn verify_key(&self, key: &LicenseKey) -> LicenseVerificationResult {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let expected_signature = self.compute_key_signature(&key.key);
        if key.signature != expected_signature {
            return LicenseVerificationResult {
                status: LicenseStatus::Invalid,
                license_type: key.license_type.clone(),
                message: "Invalid key signature".to_string(),
                remaining_time: None,
                check_timestamp: now,
            };
        }

        if let Some(ref bound_hwid) = key.bound_hwid {
            if bound_hwid != &self.local_hwid {
                return LicenseVerificationResult {
                    status: LicenseStatus::BoundToOther,
                    license_type: key.license_type.clone(),
                    message: "Key bound to different computer".to_string(),
                    remaining_time: None,
                    check_timestamp: now,
                };
            }
        }

        if let Some(expiry) = key.expiry_date {
            if now > expiry {
                let remaining = now.saturating_sub(expiry);
                return LicenseVerificationResult {
                    status: LicenseStatus::Expired,
                    license_type: key.license_type.clone(),
                    message: "License expired".to_string(),
                    remaining_time: Some(remaining),
                    check_timestamp: now,
                };
            }
        }

        LicenseVerificationResult {
            status: LicenseStatus::Active,
            license_type: key.license_type.clone(),
            message: "License is active".to_string(),
            remaining_time: key.expiry_date.map(|e| e.saturating_sub(now)),
            check_timestamp: now,
        }
    }

    pub fn verify_online(&mut self) -> Result<LicenseVerificationResult, String> {
        let key = self.current_key.as_ref()
            .ok_or("Key not loaded")?;

        let request = serde_json::json!({
            "key": key.key,
            "hwid": self.local_hwid,
            "timestamp": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        });

        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("HTTP client error: {}", e))?;

        let response = client.post(LICENSE_API_URL)
            .json(&request)
            .send()
            .map_err(|e| format!("Request error: {}", e))?;

        let body: serde_json::Value = response.json()
            .map_err(|e| format!("Response parse error: {}", e))?;

        let status_str = body["status"].as_str().unwrap_or("error");
        let message = body["message"].as_str().unwrap_or("Unknown error").to_string();

        let status = match status_str {
            "active" => LicenseStatus::Active,
            "expired" => LicenseStatus::Expired,
            "revoked" => LicenseStatus::Revoked,
            "bound_to_other" => LicenseStatus::BoundToOther,
            "invalid" => LicenseStatus::Invalid,
            _ => LicenseStatus::CheckError,
        };

        let remaining = body["remaining_seconds"].as_u64();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(LicenseVerificationResult {
            status,
            license_type: self.current_key.as_ref()
                .map(|k| k.license_type.clone())
                .unwrap_or(LicenseType::Full),
            message,
            remaining_time: remaining,
            check_timestamp: now,
        })
    }

    pub fn create_trial_key(&self) -> Result<LicenseKey, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let key_str = self.generate_trial_key_string();
        let signature = self.compute_key_signature(&key_str);

        Ok(LicenseKey {
            key: key_str,
            license_type: LicenseType::Trial,
            bound_hwid: Some(self.local_hwid.clone()),
            expiry_date: Some(now + TRIAL_DURATION_DAYS * 86400),
            activation_date: Some(now),
            signature,
        })
    }

    fn generate_trial_key_string(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        let mut result = String::new();
        let chars: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".chars().collect();

        for i in 0..16 {
            if i > 0 && i % 4 == 0 {
                result.push('-');
            }
            let idx = ((now >> (i * 4)) as usize + i) % chars.len();
            result.push(chars[idx]);
        }

        result
    }

    pub fn invalidate(&mut self) {
        self.current_key = None;
        self.verification_cache = None;
        self.cache_valid = false;
    }

    pub fn current_license_info(&self) -> Option<(String, LicenseType, Option<u64>)> {
        self.current_key.as_ref().map(|k| {
            (
                k.key.clone(),
                k.license_type.clone(),
                k.expiry_date,
            )
        })
    }
}

impl Default for LicenseManager {
    fn default() -> Self {
        Self::new(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_format_validation() {
        assert!(LicenseManager::validate_key_format("ABCD-EFGH-IJKL-MNOP"));
        assert!(LicenseManager::validate_key_format("1234-5678-9ABC-DEF0"));
        assert!(!LicenseManager::validate_key_format("ABCDE-FGHIJKLM-NOP"));
        assert!(!LicenseManager::validate_key_format("ABCD-EFGH-IJKL"));
        assert!(!LicenseManager::validate_key_format("abcd-efgh-ijkl-mnop"));
    }

    #[test]
    fn test_license_manager_creation() {
        let manager = LicenseManager::new("test-hwid".to_string());
        assert!(manager.current_key.is_none());
    }

    #[test]
    fn test_key_loading() {
        let mut manager = LicenseManager::new("test-hwid".to_string());
        let result = manager.load_key("ABCD-EFGH-IJKL-MNOP");
        assert!(result.is_ok());
        assert!(manager.current_key.is_some());
    }

    #[test]
    fn test_invalid_key_loading() {
        let mut manager = LicenseManager::new("test-hwid".to_string());
        let result = manager.load_key("INVALID-KEY");
        assert!(result.is_err());
    }

    #[test]
    fn test_license_verification_no_key() {
        let mut manager = LicenseManager::new("test-hwid".to_string());
        let result = manager.verify();
        assert_eq!(result.status, LicenseStatus::Invalid);
    }

    #[test]
    fn test_license_verification_with_key() {
        let mut manager = LicenseManager::new("test-hwid".to_string());
        manager.load_key("ABCD-EFGH-IJKL-MNOP").unwrap();
        let result = manager.verify();
        assert_eq!(result.status, LicenseStatus::Active);
    }

    #[test]
    fn test_trial_key_creation() {
        let manager = LicenseManager::new("test-hwid".to_string());
        let trial = manager.create_trial_key().unwrap();
        assert_eq!(trial.license_type, LicenseType::Trial);
        assert!(trial.bound_hwid.is_some());
        assert!(trial.expiry_date.is_some());
        assert!(LicenseManager::validate_key_format(&trial.key));
    }

    #[test]
    fn test_invalidation() {
        let mut manager = LicenseManager::new("test-hwid".to_string());
        manager.load_key("ABCD-EFGH-IJKL-MNOP").unwrap();
        assert!(manager.current_key.is_some());
        manager.invalidate();
        assert!(manager.current_key.is_none());
    }
}
