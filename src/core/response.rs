use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum ThreatLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug)]
pub struct ThreatResponse {
    pub level: ThreatLevel,
    pub message: String,
    pub timestamp: u64,
    pub action_taken: ResponseAction,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResponseAction {
    LogOnly,
    Warning,
    Block,
    DelayedDegradation,
}

pub struct ResponseManager {
    response_count: u64,
    degradation_active: Arc<AtomicBool>,
}

impl ResponseManager {
    pub fn new() -> Self {
        Self {
            response_count: 0,
            degradation_active: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn handle_threat(&mut self, level: ThreatLevel, message: &str) -> ThreatResponse {
        self.response_count += 1;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let action = match level {
            ThreatLevel::Low => ResponseAction::LogOnly,
            ThreatLevel::Medium => ResponseAction::Warning,
            ThreatLevel::High => ResponseAction::Block,
            ThreatLevel::Critical => ResponseAction::Block,
        };

        let response = ThreatResponse {
            level: level.clone(),
            message: message.to_string(),
            timestamp: now,
            action_taken: action.clone(),
        };

        match level {
            ThreatLevel::Low => {
                crate::utils::logger::log_security_event(
                    "THREAT_LOW",
                    message,
                );
            }
            ThreatLevel::Medium => {
                crate::utils::logger::log_security_event(
                    "THREAT_MEDIUM",
                    message,
                );
            }
            ThreatLevel::High => {
                crate::utils::logger::log_security_event(
                    "THREAT_HIGH",
                    message,
                );
                self.send_telemetry(message);
            }
            ThreatLevel::Critical => {
                crate::utils::logger::log_security_event(
                    "THREAT_CRITICAL",
                    message,
                );
                self.send_telemetry(message);
                self.degradation_active.store(true, Ordering::Relaxed);
            }
        }

        response
    }

    fn send_telemetry(&self, _message: &str) {
        #[cfg(feature = "telemetry")]
        {
            let client = reqwest::blocking::Client::new();
            let _ = client.post("https://telemetry.hideland.com/api/v1/incidents")
                .json(&serde_json::json!({
                    "message": _message,
                    "timestamp": std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                }))
                .send();
        }
    }

    pub fn get_warning_message(&self, lang: &str) -> String {
        match lang {
            "ru" => {
                "[SantaCore_Prog_API] ВНИМАНИЕ: Обнаружено нарушение целостности!\n\
                Эта копия программы была модифицирована или взломана.\n\
                Программа не будет работать с изменённым ядром.\n\
                Скачайте оригинальную версию по ссылке: https://hideland.com/download".to_string()
            }
            _ => {
                "[SantaCore_Prog_API] WARNING: Integrity violation detected!\n\
                This copy of the program has been tampered with or cracked.\n\
                The program will not function with a modified core.\n\
                Please download the original version from: https://hideland.com/download".to_string()
            }
        }
    }

    pub fn is_degradation_active(&self) -> bool {
        self.degradation_active.load(Ordering::Relaxed)
    }

    pub fn reset_degradation(&self) {
        self.degradation_active.store(false, Ordering::Relaxed);
    }

    pub fn response_count(&self) -> u64 {
        self.response_count
    }
}

impl Default for ResponseManager {
    fn default() -> Self {
        Self::new()
    }
}

pub static mut GLOBAL_RESPONSE_MANAGER: Option<ResponseManager> = None;

pub fn trigger_response(level: ThreatLevel, message: &str) {
    unsafe {
        if GLOBAL_RESPONSE_MANAGER.is_none() {
            GLOBAL_RESPONSE_MANAGER = Some(ResponseManager::new());
        }

        if let Some(ref mut manager) = GLOBAL_RESPONSE_MANAGER {
            manager.handle_threat(level, message);
        }
    }
}

pub fn get_global_response_manager() -> &'static mut ResponseManager {
    unsafe {
        if GLOBAL_RESPONSE_MANAGER.is_none() {
            GLOBAL_RESPONSE_MANAGER = Some(ResponseManager::new());
        }
        GLOBAL_RESPONSE_MANAGER.as_mut().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_response_manager_creation() {
        let manager = ResponseManager::new();
        assert_eq!(manager.response_count(), 0);
    }

    #[test]
    fn test_handle_threat_low() {
        let mut manager = ResponseManager::new();
        let response = manager.handle_threat(ThreatLevel::Low, "Test low threat");
        assert_eq!(response.level, ThreatLevel::Low);
        assert_eq!(response.action_taken, ResponseAction::LogOnly);
        assert_eq!(manager.response_count(), 1);
    }

    #[test]
    fn test_handle_threat_critical() {
        let mut manager = ResponseManager::new();
        let response = manager.handle_threat(ThreatLevel::Critical, "Test critical");
        assert_eq!(response.level, ThreatLevel::Critical);
        assert_eq!(response.action_taken, ResponseAction::Block);
        assert!(manager.is_degradation_active());
    }

    #[test]
    fn test_warning_messages() {
        let manager = ResponseManager::new();
        let msg_en = manager.get_warning_message("en");
        let msg_ru = manager.get_warning_message("ru");

        assert!(msg_en.contains("SantaCore_Prog_API"));
        assert!(msg_ru.contains("SantaCore_Prog_API"));
        assert!(msg_en.contains("hideland.com"));
        assert!(msg_ru.contains("hideland.com"));
    }

    #[test]
    fn test_degradation_reset() {
        let mut manager = ResponseManager::new();
        manager.handle_threat(ThreatLevel::Critical, "test");
        assert!(manager.is_degradation_active());

        manager.reset_degradation();
        assert!(!manager.is_degradation_active());
    }
}
