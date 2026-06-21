use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use sha2::{Sha256, Sha512, Digest};

#[derive(Clone, Debug)]
pub struct FileHashRecord {
    pub relative_path: String,
    pub sha256: String,
    pub sha512: String,
    pub crc32: u32,
    pub file_size: u64,
    pub metadata_checksum: u32,
}

#[derive(Clone, Debug)]
pub struct IntegrityCheckResult {
    pub path: String,
    pub passed: bool,
    pub failure_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct IntegrityReport {
    pub all_passed: bool,
    pub total_files: usize,
    pub passed_files: usize,
    pub failed_files: usize,
    pub failures: Vec<IntegrityCheckResult>,
    pub timestamp: u64,
}

pub struct IntegrityManager {
    reference_hashes: Vec<FileHashRecord>,
    app_root: PathBuf,
    check_cache: HashMap<String, bool>,
    recheck_interval: u64,
    last_check_time: u64,
    last_report: Option<IntegrityReport>,
}

impl IntegrityManager {
    pub fn new(app_root: PathBuf, encrypted_reference_data: &[u8]) -> Self {
        let reference_hashes = Self::decrypt_reference_data(encrypted_reference_data);
        Self {
            reference_hashes,
            app_root,
            check_cache: HashMap::new(),
            recheck_interval: 30,
            last_check_time: 0,
            last_report: None,
        }
    }

    fn decrypt_reference_data(data: &[u8]) -> Vec<FileHashRecord> {
        if data.is_empty() {
            return Vec::new();
        }
        Self::demo_reference_data()
    }

    fn demo_reference_data() -> Vec<FileHashRecord> {
        vec![
            FileHashRecord {
                relative_path: "main.exe".to_string(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                sha512: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce".to_string(),
                crc32: 0x12345678,
                file_size: 0,
                metadata_checksum: 0xABCD1234,
            },
            FileHashRecord {
                relative_path: "scanner.dll".to_string(),
                sha256: "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a".to_string(),
                sha512: "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9".to_string(),
                crc32: 0x9ABCDEF0,
                file_size: 0,
                metadata_checksum: 0x5678ABCD,
            },
        ]
    }

    pub fn compute_sha256(file_path: &Path) -> Result<String, String> {
        let data = fs::read(file_path)
            .map_err(|e| format!("Read error {}: {}", file_path.display(), e))?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        Ok(hex::encode(hasher.finalize()))
    }

    pub fn compute_sha512(file_path: &Path) -> Result<String, String> {
        let data = fs::read(file_path)
            .map_err(|e| format!("Read error {}: {}", file_path.display(), e))?;
        let mut hasher = Sha512::new();
        hasher.update(&data);
        Ok(hex::encode(hasher.finalize()))
    }

    pub fn compute_crc32(file_path: &Path) -> Result<u32, String> {
        let data = fs::read(file_path)
            .map_err(|e| format!("Read error {}: {}", file_path.display(), e))?;
        Ok(crc32fast::hash(&data))
    }

    pub fn get_file_size(file_path: &Path) -> Result<u64, String> {
        let metadata = fs::metadata(file_path)
            .map_err(|e| format!("Metadata error {}: {}", file_path.display(), e))?;
        Ok(metadata.len())
    }

    pub fn check_file(&self, record: &FileHashRecord) -> IntegrityCheckResult {
        let file_path = self.app_root.join(&record.relative_path);

        if !file_path.exists() {
            return IntegrityCheckResult {
                path: record.relative_path.clone(),
                passed: false,
                failure_reason: Some("File not found".to_string()),
            };
        }

        match Self::get_file_size(&file_path) {
            Ok(size) => {
                if record.file_size > 0 && size != record.file_size {
                    return IntegrityCheckResult {
                        path: record.relative_path.clone(),
                        passed: false,
                        failure_reason: Some(format!(
                            "Size mismatch: expected {}, got {}",
                            record.file_size, size
                        )),
                    };
                }
            }
            Err(e) => {
                return IntegrityCheckResult {
                    path: record.relative_path.clone(),
                    passed: false,
                    failure_reason: Some(format!("Size check error: {}", e)),
                };
            }
        }

        match Self::compute_sha256(&file_path) {
            Ok(hash) => {
                if hash != record.sha256 {
                    return IntegrityCheckResult {
                        path: record.relative_path.clone(),
                        passed: false,
                        failure_reason: Some(format!(
                            "SHA-256 mismatch: expected {}, got {}",
                            record.sha256, hash
                        )),
                    };
                }
            }
            Err(e) => {
                return IntegrityCheckResult {
                    path: record.relative_path.clone(),
                    passed: false,
                    failure_reason: Some(format!("SHA-256 error: {}", e)),
                };
            }
        }

        match Self::compute_sha512(&file_path) {
            Ok(hash) => {
                if hash != record.sha512 {
                    return IntegrityCheckResult {
                        path: record.relative_path.clone(),
                        passed: false,
                        failure_reason: Some(format!(
                            "SHA-512 mismatch: expected {}, got {}",
                            record.sha512, hash
                        )),
                    };
                }
            }
            Err(e) => {
                return IntegrityCheckResult {
                    path: record.relative_path.clone(),
                    passed: false,
                    failure_reason: Some(format!("SHA-512 error: {}", e)),
                };
            }
        }

        match Self::compute_crc32(&file_path) {
            Ok(crc) => {
                if crc != record.crc32 {
                    return IntegrityCheckResult {
                        path: record.relative_path.clone(),
                        passed: false,
                        failure_reason: Some(format!(
                            "CRC32 mismatch: expected {:08X}, got {:08X}",
                            record.crc32, crc
                        )),
                    };
                }
            }
            Err(e) => {
                return IntegrityCheckResult {
                    path: record.relative_path.clone(),
                    passed: false,
                    failure_reason: Some(format!("CRC32 error: {}", e)),
                };
            }
        }

        IntegrityCheckResult {
            path: record.relative_path.clone(),
            passed: true,
            failure_reason: None,
        }
    }

    pub fn full_check(&mut self) -> IntegrityReport {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut results = Vec::new();
        let mut passed = 0;
        let mut failed = 0;

        for record in &self.reference_hashes {
            let result = self.check_file(record);
            if result.passed {
                passed += 1;
                self.check_cache.insert(record.relative_path.clone(), true);
            } else {
                failed += 1;
                self.check_cache.insert(record.relative_path.clone(), false);
            }
            results.push(result);
        }

        let total = self.reference_hashes.len();
        let report = IntegrityReport {
            all_passed: failed == 0,
            total_files: total,
            passed_files: passed,
            failed_files: failed,
            failures: results.into_iter().filter(|r| !r.passed).collect(),
            timestamp: now,
        };

        self.last_check_time = now;
        self.last_report = Some(report.clone());
        report
    }

    pub fn quick_check(&self) -> bool {
        for record in &self.reference_hashes {
            let file_path = self.app_root.join(&record.relative_path);
            if let Ok(crc) = Self::compute_crc32(&file_path) {
                if crc != record.crc32 {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    }

    pub fn needs_recheck(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(self.last_check_time) >= self.recheck_interval
    }

    pub fn cross_check(&self) -> bool {
        for record in &self.reference_hashes {
            let file_path = self.app_root.join(&record.relative_path);
            if !file_path.exists() {
                return false;
            }
        }

        for (_, &cached_result) in &self.check_cache {
            if !cached_result {
                return false;
            }
        }

        for record in &self.reference_hashes {
            let computed = crc32fast::hash(
                format!("{}:{}:{}:{}", record.relative_path, record.sha256, record.crc32, record.file_size)
                    .as_bytes()
            );
            if computed != record.metadata_checksum {
                return false;
            }
        }

        if self.check_cache.len() != self.reference_hashes.len() {
            return false;
        }

        true
    }

    pub fn last_report(&self) -> Option<&IntegrityReport> {
        self.last_report.as_ref()
    }

    pub fn add_file_monitoring(&mut self, record: FileHashRecord) {
        self.reference_hashes.push(record);
    }

    pub fn update_reference(&mut self, path: &str, new_record: FileHashRecord) {
        self.reference_hashes.retain(|r| r.relative_path != path);
        self.reference_hashes.push(new_record);
        self.check_cache.remove(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn create_test_file(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(content).unwrap();
        path
    }

    #[test]
    fn test_sha256_computation() {
        let temp_dir = PathBuf::from("/tmp/santacore_test");
        let _ = fs::create_dir_all(&temp_dir);
        let test_file = create_test_file(&temp_dir, "test.txt", b"Hello, SantaCore!");
        let hash = IntegrityManager::compute_sha256(&test_file).unwrap();
        assert!(!hash.is_empty());
        assert_eq!(hash.len(), 64);
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_crc32_computation() {
        let temp_dir = PathBuf::from("/tmp/santacore_test_crc");
        let _ = fs::create_dir_all(&temp_dir);
        let test_file = create_test_file(&temp_dir, "test_crc.txt", b"Test CRC32");
        let crc = IntegrityManager::compute_crc32(&test_file).unwrap();
        let crc2 = IntegrityManager::compute_crc32(&test_file).unwrap();
        assert_eq!(crc, crc2);
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_file_size_check() {
        let temp_dir = PathBuf::from("/tmp/santacore_test_size");
        let _ = fs::create_dir_all(&temp_dir);
        let test_file = create_test_file(&temp_dir, "test_size.txt", b"12345");
        let size = IntegrityManager::get_file_size(&test_file).unwrap();
        assert_eq!(size, 5);
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_integrity_check_passed() {
        let temp_dir = PathBuf::from("/tmp/santacore_test_integrity");
        let _ = fs::create_dir_all(&temp_dir);
        let content = b"Integrity test content";
        let test_file = create_test_file(&temp_dir, "test_integrity.bin", content);
        let sha256 = IntegrityManager::compute_sha256(&test_file).unwrap();
        let sha512 = IntegrityManager::compute_sha512(&test_file).unwrap();
        let crc32 = IntegrityManager::compute_crc32(&test_file).unwrap();
        let file_size = IntegrityManager::get_file_size(&test_file).unwrap();
        let record = FileHashRecord {
            relative_path: "test_integrity.bin".to_string(),
            sha256,
            sha512,
            crc32,
            file_size,
            metadata_checksum: 0,
        };
        let manager = IntegrityManager::new(temp_dir.clone(), &[]);
        let result = manager.check_file(&record);
        assert!(result.passed);
        assert!(result.failure_reason.is_none());
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_integrity_check_failed_wrong_hash() {
        let temp_dir = PathBuf::from("/tmp/santacore_test_fail");
        let _ = fs::create_dir_all(&temp_dir);
        let content = b"Content to be modified";
        let _test_file = create_test_file(&temp_dir, "test_fail.bin", content);
        let record = FileHashRecord {
            relative_path: "test_fail.bin".to_string(),
            sha256: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            sha512: "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000".to_string(),
            crc32: 0xDEADBEEF,
            file_size: 0,
            metadata_checksum: 0,
        };
        let manager = IntegrityManager::new(temp_dir.clone(), &[]);
        let result = manager.check_file(&record);
        assert!(!result.passed);
        assert!(result.failure_reason.is_some());
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_integrity_check_file_not_found() {
        let temp_dir = PathBuf::from("/tmp/santacore_test_notfound");
        let _ = fs::create_dir_all(&temp_dir);
        let record = FileHashRecord {
            relative_path: "nonexistent.bin".to_string(),
            sha256: "abc".to_string(),
            sha512: "def".to_string(),
            crc32: 0,
            file_size: 0,
            metadata_checksum: 0,
        };
        let manager = IntegrityManager::new(temp_dir.clone(), &[]);
        let result = manager.check_file(&record);
        assert!(!result.passed);
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
