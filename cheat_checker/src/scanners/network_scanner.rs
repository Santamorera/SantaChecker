use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct NetworkScanner {
    db: CheatDatabase,
}

impl NetworkScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_connections());
        results.extend(self.scan_listening());
        results.extend(self.scan_arp());

        results
    }

    fn scan_connections(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("netstat")
            .args(["-ano"])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if stdout.contains(&pattern.to_lowercase()) {
                        let mut evidence_lines = Vec::new();

                        for line in stdout.lines() {
                            if line.contains(&pattern.to_lowercase()) {
                                evidence_lines.push(line.trim().to_string());
                                if evidence_lines.len() >= 5 {
                                    break;
                                }
                            }
                        }

                        let evidence = if evidence_lines.is_empty() {
                            format!("Network connection: {}", pattern)
                        } else {
                            evidence_lines.join("\n  ")
                        };

                        results.push(ScanResult {
                            category: "network".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence,
                            severity: "high".to_string(),
                            confidence: 55,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_listening(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("netstat")
            .args(["-ano", "-p", "tcp"])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if stdout.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "network".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Listening port: {}", pattern),
                            severity: "high".to_string(),
                            confidence: 55,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_arp(&self) -> Vec<ScanResult> {
        Vec::new()
    }
}

impl Default for NetworkScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_scanner_creation() {
        let scanner = NetworkScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = NetworkScanner::new();
        let _results = scanner.scan();
    }
}
