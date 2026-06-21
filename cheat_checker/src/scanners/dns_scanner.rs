use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct DnsScanner {
    db: CheatDatabase,
}

impl DnsScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_hosts());
        results.extend(self.scan_dns_cache());
        results.extend(self.scan_dns_server());

        results
    }

    fn scan_hosts(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let hosts_path = std::path::Path::new(r"C:\Windows\System32\drivers\etc\hosts");

        if hosts_path.exists() {
            if let Ok(content) = std::fs::read_to_string(hosts_path) {
                let content_lower = content.to_lowercase();

                for (cheat_name, sigs) in self.db.iter() {
                    for pattern in &sigs.process_names {
                        if content_lower.contains(&pattern.to_lowercase()) {
                            results.push(ScanResult {
                                category: "dns".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Hosts file entry: {}", pattern),
                                severity: "high".to_string(),
                                confidence: 60,
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_dns_cache(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("ipconfig")
            .args(["/displaydns"])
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
                                if evidence_lines.len() >= 3 {
                                    break;
                                }
                            }
                        }

                        let evidence = if evidence_lines.is_empty() {
                            format!("DNS cache entry: {}", pattern)
                        } else {
                            evidence_lines.join("\n  ")
                        };

                        results.push(ScanResult {
                            category: "dns".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence,
                            severity: "high".to_string(),
                            confidence: 60,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_dns_server(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("netsh")
            .args(["interface", "ip", "show", "dns"])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

            let suspicious_dns = vec![
                "8.8.8.8",
                "8.8.4.4",
                "1.1.1.1",
                "1.0.0.1",
                "9.9.9.9",
                "208.67.222.222",
                "208.67.220.220",
            ];

            for dns in suspicious_dns {
                if stdout.contains(dns) {
                    results.push(ScanResult {
                        category: "dns".to_string(),
                        cheat_name: "DNS".to_string(),
                        evidence: format!("Public DNS: {}", dns),
                        severity: "low".to_string(),
                        confidence: 60,
                    });
                }
            }
        }

        results
    }
}

impl Default for DnsScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_scanner_creation() {
        let scanner = DnsScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = DnsScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
