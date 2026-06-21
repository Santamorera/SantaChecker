use super::signatures::CheatDatabase;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct ClipboardScanner {
    db: CheatDatabase,
}

impl ClipboardScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();
        results.extend(self.scan_powershell_history());
        results
    }

    fn scan_powershell_history(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let home = match dirs::home_dir() {
            Some(h) => h,
            None => return results,
        };

        let history_path = home
            .join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("PowerShell")
            .join("PSReadLine")
            .join("ConsoleHost_history.txt");

        if !history_path.exists() {
            return results;
        }

        let content = match std::fs::read_to_string(&history_path) {
            Ok(c) => c,
            Err(_) => return results,
        };

        for line in content.lines() {
            let line_lower = line.to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if line_lower.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "powershell_history".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("PowerShell history: {}", line),
                            severity: "high".to_string(),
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

impl Default for ClipboardScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clipboard_scanner_creation() {
        let scanner = ClipboardScanner::new();
        assert_eq!(scanner.db.len(), 66);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = ClipboardScanner::new();
        let _results = scanner.scan();
    }
}
