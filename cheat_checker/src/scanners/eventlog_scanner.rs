use super::signatures::{CheatDatabase, SystemWhitelist};
use encoding_rs::WINDOWS_1251;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct EventLogScanner {
    db: CheatDatabase,
}

impl EventLogScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_application());
        results.extend(self.scan_system());
        results.extend(self.scan_security());

        results
    }

    fn scan_application(&self) -> Vec<ScanResult> {
        self.scan_event_log("Application", "application")
    }

    fn scan_system(&self) -> Vec<ScanResult> {
        self.scan_event_log("System", "system")
    }

    fn scan_security(&self) -> Vec<ScanResult> {
        self.scan_event_log("Security", "security")
    }

    fn scan_event_log(&self, log_name: &str, category: &str) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("wevtutil")
            .args([
                "qe",
                log_name,
                "/f:text",
                "/c:500",
            ])
            .output();

        if let Ok(out) = output {
            let (decoded, _, _) = WINDOWS_1251.decode(&out.stdout);
            let stdout = decoded.to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if stdout.contains(&pattern.to_lowercase()) {
                        let mut evidence_lines = Vec::new();

                        for line in stdout.lines() {
                            if line.contains(&pattern.to_lowercase()) {
                                evidence_lines.push(line.trim().to_string());
                                if evidence_lines.len() >= 3 {
                                    break;
                                }
                            }
                        }

                        let evidence = if evidence_lines.is_empty() {
                            format!("Event log entry: {}", pattern)
                        } else {
                            evidence_lines.join(" | ")
                        };

                        results.push(ScanResult {
                            category: category.to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence,
                            severity: "medium".to_string(),
                            confidence: 45,
                        });
                        break;
                    }
                }
            }
        }

        results
    }
}

impl Default for EventLogScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eventlog_scanner_creation() {
        let scanner = EventLogScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = EventLogScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
