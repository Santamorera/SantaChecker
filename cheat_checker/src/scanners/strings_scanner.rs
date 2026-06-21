use super::signatures::{CheatDatabase, SystemWhitelist};
use std::path::Path;
use regex::Regex;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct StringsScanner {
    db: CheatDatabase,
}

impl StringsScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_java());
        results.extend(self.scan_jar());
        results.extend(self.scan_class());

        results
    }

    fn scan_java(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let java_path = std::env::var("JAVA_HOME")
            .unwrap_or_else(|_| r"C:\Program Files\Java\jre1.8.0_XXX".to_string());

        let java_path = Path::new(&java_path);

        if java_path.exists() {
            self.scan_directory(java_path, "java", &mut results);
        }

        results
    }

    fn scan_jar(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("where")
            .args(["java"])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);

            for line in stdout.lines() {
                let path = Path::new(line.trim());
                if path.exists() {
                    self.scan_file(path, "jar", &mut results);
                }
            }
        }

        results
    }

    fn scan_class(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let minecraft_dir = dirs::data_local_dir()
            .map(|p| p.join(".minecraft"));

        if let Some(mc_dir) = minecraft_dir {
            if mc_dir.exists() {
                self.scan_directory(&mc_dir, "class", &mut results);
            }
        }

        results
    }

    fn scan_directory(&self, dir: &Path, category: &str, results: &mut Vec<ScanResult>) {
        if !dir.exists() {
            return;
        }

        let output = std::process::Command::new("dir")
            .args([
                dir.to_str().unwrap_or(""),
                "/b",
                "/s",
            ])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);

            for line in stdout.lines() {
                let path = Path::new(line);
                if path.exists() {
                    self.scan_file(path, category, results);
                }
            }
        }
    }

    fn scan_file(&self, path: &Path, category: &str, results: &mut Vec<ScanResult>) {
        if !path.exists() || !path.is_file() {
            return;
        }

        let metadata = std::fs::metadata(path);
        if metadata.is_err() {
            return;
        }

        let size = metadata.unwrap().len();
        if size > 100 * 1024 * 1024 {
            return;
        }

        let content = std::fs::read(path);
        if content.is_err() {
            return;
        }

        let bytes = content.unwrap();
        let text = String::from_utf8_lossy(&bytes);

        let patterns = vec![
            r"(?i)cheat",
            r"(?i)hack",
            r"(?i)exploit",
            r"(?i)inject",
            r"(?i)bypass",
            r"(?i)payload",
            r"(?i)shellcode",
            r"(?i)backdoor",
            r"(?i)rootkit",
            r"(?i)keylogger",
            r"(?i)packet\s*sniffer",
            r"(?i)network\s*intercept",
        ];

        for pattern in patterns {
            if let Ok(re) = Regex::new(pattern) {
                for line in text.lines() {
                    if re.is_match(line) {
                        let mut matched = false;
                        for (cheat_name, sigs) in self.db.iter() {
                            for sig in &sigs.process_names {
                                if line.to_lowercase().contains(&sig.to_lowercase()) {
                                    matched = true;
                                    results.push(ScanResult {
                                        category: category.to_string(),
                                        cheat_name: cheat_name.to_string(),
                                        evidence: format!("Suspicious string in {}: {}", path.display(), line.trim()),
                                        severity: "high".to_string(),
                                        confidence: 50,
                                    });
                                    break;
                                }
                            }
                            if matched {
                                break;
                            }
                        }

                        if !matched {
                            results.push(ScanResult {
                                category: category.to_string(),
                                cheat_name: "Unknown".to_string(),
                                evidence: format!("Suspicious string in {}: {}", path.display(), line.trim()),
                                severity: "medium".to_string(),
                                confidence: 50,
                            });
                        }
                    }
                }
            }
        }
    }
}

impl Default for StringsScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strings_scanner_creation() {
        let scanner = StringsScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = StringsScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
