use super::signatures::CheatDatabase;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct BrowserScanner {
    db: CheatDatabase,
}

impl BrowserScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_chrome());
        results.extend(self.scan_firefox());
        results.extend(self.scan_edge());

        results
    }

    fn scan_chrome(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let chrome_dirs = vec![
            dirs::config_dir().map(|p| p.join("Google").join("Chrome").join("User Data")),
            dirs::data_local_dir().map(|p| p.join("Google").join("Chrome").join("User Data")),
        ];

        for dir in chrome_dirs.into_iter().flatten() {
            if !dir.exists() {
                continue;
            }
            self.scan_browser_dir(&dir, "chrome", &mut results);
        }

        results
    }

    fn scan_firefox(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let firefox_dirs = vec![dirs::home_dir().map(|p| {
            p.join("AppData")
                .join("Roaming")
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles")
        })];

        for dir in firefox_dirs.into_iter().flatten() {
            if !dir.exists() {
                continue;
            }
            self.scan_browser_dir(&dir, "firefox", &mut results);
        }

        results
    }

    fn scan_edge(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let edge_dirs = vec![
            dirs::config_dir().map(|p| p.join("Microsoft").join("Edge").join("User Data")),
            dirs::data_local_dir().map(|p| p.join("Microsoft").join("Edge").join("User Data")),
        ];

        for dir in edge_dirs.into_iter().flatten() {
            if !dir.exists() {
                continue;
            }
            self.scan_browser_dir(&dir, "edge", &mut results);
        }

        results
    }

    fn scan_browser_dir(&self, dir: &Path, browser: &str, results: &mut Vec<ScanResult>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if name.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: browser.to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("{} browser data: {}", browser, entry.file_name().to_string_lossy()),
                            severity: "high".to_string(),
                            confidence: 55,
                        });
                        break;
                    }
                }
            }
        }
    }
}

impl Default for BrowserScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_browser_scanner_creation() {
        let scanner = BrowserScanner::new();
        assert_eq!(scanner.db.len(), 66);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = BrowserScanner::new();
        let _results = scanner.scan();
    }
}
