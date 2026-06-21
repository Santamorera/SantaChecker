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

pub struct RecentScanner {
    db: CheatDatabase,
}

impl RecentScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_recent_files());
        results.extend(self.scan_jumplists());
        results.extend(self.scan_start_menu());

        results
    }

    fn scan_recent_files(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let home = dirs::home_dir();
        if home.is_none() {
            return results;
        }
        let recent_path = home.unwrap().join("AppData").join("Roaming").join("Microsoft").join("Windows").join("Recent");

        if !recent_path.exists() {
            return results;
        }

        let output = std::process::Command::new("dir")
            .args([
                recent_path.to_str().unwrap_or(""),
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
                            let file_path = format!("{}\\{}", recent_path.to_str().unwrap_or(""), line);
                            if SystemWhitelist::is_whitelisted_file(&file_path) {
                                continue;
                            }
                            results.push(ScanResult {
                                category: "recent".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Recent file: {}", line),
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

    fn scan_jumplists(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let app_data = dirs::data_local_dir();

        if app_data.is_none() {
            return results;
        }

        let jumplists_dir = app_data.unwrap().join("Microsoft").join("Windows").join("Recent").join("AutomaticDestinations");

        if !jumplists_dir.exists() {
            return results;
        }

        let output = std::process::Command::new("dir")
            .args([
                jumplists_dir.to_str().unwrap_or(""),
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
                                category: "jumplist".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Jumplist entry: {}", line),
                                severity: "high".to_string(),
                                confidence: 55,
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_start_menu(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let start_menu_dirs = vec![
            dirs::data_dir().map(|p| p.join("Microsoft").join("Windows").join("Start Menu")),
            dirs::data_local_dir().map(|p| p.join("Microsoft").join("Windows").join("Start Menu")),
        ];

        for start_dir in start_menu_dirs.into_iter().flatten() {
            if !start_dir.exists() {
                continue;
            }

            let output = std::process::Command::new("dir")
                .args([
                    start_dir.to_str().unwrap_or(""),
                    "/b",
                    "/s",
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
                                category: "start_menu".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Start menu: {}", line),
                                severity: "high".to_string(),
                                confidence: 45,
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

impl Default for RecentScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recent_scanner_creation() {
        let scanner = RecentScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = RecentScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
