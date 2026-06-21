use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

pub struct Logger {
    log_file: Option<Mutex<std::fs::File>>,
    log_dir: PathBuf,
}

impl Logger {
    pub fn new() -> Self {
        let log_dir = dirs().unwrap_or_else(|| PathBuf::from("."));

        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("santacore.log"))
            .ok()
            .map(|f| Mutex::new(f));

        Self {
            log_file,
            log_dir,
        }
    }

    pub fn log(&self, level: &str, module: &str, message: &str) {
        let timestamp = chrono_timestamp();
        let log_entry = format!("[{}] [{}] [{}] {}\n", timestamp, level, module, message);

        if let Some(ref file) = self.log_file {
            if let Ok(mut f) = file.lock() {
                let _ = f.write_all(log_entry.as_bytes());
            }
        }
    }

    pub fn log_encrypted(&self, level: &str, module: &str, message: &str) {
        let timestamp = chrono_timestamp();
        let log_entry = format!("[{}] [{}] [{}] {}\n", timestamp, level, module, message);

        let key = derive_log_key();
        let encrypted = xor_encrypt(log_entry.as_bytes(), &key);

        let encrypted_path = self.log_dir.join("santacore_encrypted.log");
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(encrypted_path)
        {
            let _ = file.write_all(&encrypted);
            let _ = file.write_all(b"\n---\n");
        }
    }

    pub fn read_logs(&self) -> Result<String, String> {
        let log_path = self.log_dir.join("santacore.log");
        std::fs::read_to_string(log_path)
            .map_err(|e| format!("Failed to read logs: {}", e))
    }

    pub fn clear_logs(&self) -> Result<(), String> {
        let log_path = self.log_dir.join("santacore.log");
        std::fs::write(&log_path, "")
            .map_err(|e| format!("Failed to clear logs: {}", e))
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}

fn chrono_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
    .as_secs();
    format!("{}", now)
}

fn derive_log_key() -> Vec<u8> {
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(b"santacore_log_key");
    hasher.finalize().to_vec()
}

fn xor_encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .zip(key.iter().cycle())
        .map(|(d, k)| d ^ k)
        .collect()
}

fn dirs() -> Option<PathBuf> {
    std::env::current_dir().ok()
}

static mut GLOBAL_LOGGER: Option<Logger> = None;

pub fn log_security_event(event_type: &str, details: &str) {
    unsafe {
        if GLOBAL_LOGGER.is_none() {
            GLOBAL_LOGGER = Some(Logger::new());
        }

        if let Some(ref logger) = GLOBAL_LOGGER {
            logger.log("SECURITY", event_type, details);
        }
    }
}

pub fn log_info(module: &str, message: &str) {
    unsafe {
        if GLOBAL_LOGGER.is_none() {
            GLOBAL_LOGGER = Some(Logger::new());
        }

        if let Some(ref logger) = GLOBAL_LOGGER {
            logger.log("INFO", module, message);
        }
    }
}

pub fn log_error(module: &str, message: &str) {
    unsafe {
        if GLOBAL_LOGGER.is_none() {
            GLOBAL_LOGGER = Some(Logger::new());
        }

        if let Some(ref logger) = GLOBAL_LOGGER {
            logger.log("ERROR", module, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_logger_creation() {
        let logger = Logger::new();
        assert!(logger.log_file.is_some());
    }

    #[test]
    fn test_log_entry() {
        let logger = Logger::new();
        logger.log("TEST", "module", "test message");
    }

    #[test]
    fn test_read_logs() {
        let logger = Logger::new();
        let _ = logger.log("TEST", "module", "test for reading");
        let logs = logger.read_logs();
        assert!(logs.is_ok());
    }
}
