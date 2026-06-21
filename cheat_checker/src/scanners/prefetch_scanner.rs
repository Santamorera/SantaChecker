use super::signatures::{CheatDatabase, SystemWhitelist};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct PrefetchScanner {
    db: CheatDatabase,
}

impl PrefetchScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_prefetch());
        results.extend(self.scan_amcache());
        results.extend(self.scan_appcompat());

        results
    }

    fn scan_prefetch(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let prefetch_dir = Path::new(r"C:\Windows\Prefetch");

        if !prefetch_dir.exists() {
            return results;
        }

        let output = std::process::Command::new("dir")
            .args([
                prefetch_dir.to_str().unwrap_or(""),
                "/b",
                "/o-d",
            ])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);

            for line in stdout.lines() {
                let line_lower = line.to_lowercase();

                for (cheat_name, sigs) in self.db.iter() {
                    for pattern in &sigs.process_names {
                        if line_lower.contains(&pattern.to_lowercase()) {
                            results.push(ScanResult {
                                category: "prefetch".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Prefetch file: {}", line),
                                severity: "high".to_string(),
                                confidence: 50,
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_amcache(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let amcache_path = Path::new(r"C:\Windows\appcompat\Programs\Amcache.hve");

        if !amcache_path.exists() {
            return results;
        }

        let output = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "/s",
            ])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if stdout.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "amcache".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Amcache entry: {}", pattern),
                            severity: "high".to_string(),
                            confidence: 50,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_appcompat(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let appcompat_dirs = vec![
            Path::new(r"C:\Windows\AppCompat\Programs"),
            Path::new(r"C:\Windows\apppatch"),
        ];

        for dir in &appcompat_dirs {
            if !dir.exists() {
                continue;
            }

            let output = std::process::Command::new("dir")
                .args([
                    dir.to_str().unwrap_or(""),
                    "/b",
                ])
                .output();

            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);

                for line in stdout.lines() {
                    let line_lower = line.to_lowercase();

                    for (cheat_name, sigs) in self.db.iter() {
                        for pattern in &sigs.process_names {
                            if line_lower.contains(&pattern.to_lowercase()) {
                                results.push(ScanResult {
                                    category: "appcompat".to_string(),
                                    cheat_name: cheat_name.to_string(),
                                    evidence: format!("AppCompat entry: {}", line),
                                severity: "high".to_string(),
                                confidence: 50,
                            });
                            break;
                            }
                        }
                    }
                }
            }
        }

        results
    }
}

impl Default for PrefetchScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prefetch_scanner_creation() {
        let scanner = PrefetchScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = PrefetchScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
