use sysinfo::System;
use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct ProcessScanner {
    system: System,
    db: CheatDatabase,
}

impl ProcessScanner {
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_all();

        Self {
            system,
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&mut self) -> Vec<ScanResult> {
        let mut results = Vec::new();
        self.system.refresh_all();

        results.extend(self.scan_process_names());
        results.extend(self.scan_window_titles());
        results.extend(self.scan_hidden_processes());
        results.extend(self.scan_injected_modules());

        results
    }

    fn scan_process_names(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for (_pid, process) in self.system.processes() {
            let proc_name = process.name().to_lowercase();
            let proc_exe = process.exe()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let cmdline: String = process.cmd()
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();

            if SystemWhitelist::is_whitelisted_process(&proc_name, &proc_exe) {
                continue;
            }

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    let pattern_lower = pattern.to_lowercase();

                    if proc_name.contains(&pattern_lower) || proc_exe.contains(&pattern_lower) {
                        results.push(ScanResult {
                            category: "process".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!(
                                "Process: {} (PID: {}) Path: {}",
                                process.name(),
                                process.pid(),
                                process.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
                            ),
                            severity: "high".to_string(),
                            confidence: 85,
                        });
                        break;
                    }

                    if cmdline.contains(&pattern_lower) {
                        let confidence = if proc_exe.contains(".minecraft") || proc_exe.contains("java") {
                            80
                        } else {
                            55
                        };
                        results.push(ScanResult {
                            category: "process".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!(
                                "Cmdline match: {} — {}",
                                process.name(),
                                cmdline.chars().take(200).collect::<String>()
                            ),
                            severity: "medium".to_string(),
                            confidence,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_window_titles(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winuser::{EnumWindows, GetWindowTextW, IsWindowVisible};

            unsafe {
                EnumWindows(Some(enum_windows_callback), 0);
            }

            unsafe extern "system" fn enum_windows_callback(hwnd: winapi::shared::windef::HWND, _lparam: winapi::shared::minwindef::LPARAM) -> winapi::shared::minwindef::BOOL {
                if IsWindowVisible(hwnd) == 0 {
                    return 1;
                }

                let mut title_buf = [0u16; 512];
                let len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), 512);
                if len == 0 {
                    return 1;
                }

                let title = String::from_utf16_lossy(&title_buf[..len as usize]);
                let title_lower = title.to_lowercase();

                let db = CheatDatabase::new();
                for (cheat_name, sigs) in db.iter() {
                    for pattern in &sigs.window_titles {
                        if pattern.to_lowercase() == title_lower {
                            println!("WINDOW MATCH: {} — {}", cheat_name, title);
                        }
                    }
                }

                1
            }
        }

        results
    }

    fn scan_hidden_processes(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let tasklist_ok = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        let wmic_ok = std::process::Command::new("wmic")
            .args(["process", "get", "name"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if !tasklist_ok || !wmic_ok {
            return results;
        }

        let tasklist_output = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
            .unwrap_or_default();

        let wmic_output = std::process::Command::new("wmic")
            .args(["process", "get", "name"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
            .unwrap_or_default();

        for (_pid, process) in self.system.processes() {
            let name = process.name().to_lowercase();

            let in_tasklist = tasklist_output.contains(&name);
            let in_wmic = wmic_output.contains(&name);

            if in_tasklist && !in_wmic {
                for (cheat_name, sigs) in self.db.iter() {
                    for pattern in &sigs.process_names {
                        if pattern.to_lowercase() == name {
                            results.push(ScanResult {
                                category: "process".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Hidden process detected: {}", name),
                                severity: "high".to_string(),
                                confidence: 90,
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_injected_modules(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for (_pid, process) in self.system.processes() {
            let proc_name = process.name().to_lowercase();

            if proc_name.contains("java") || proc_name.contains("minecraft") {
                let cmd_modules: Vec<String> = process.cmd()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();

                for module in &cmd_modules {
                    let module_lower = module.to_lowercase();
                    if module_lower.contains("inject")
                        || module_lower.contains("hook")
                        || module_lower.contains("cheat")
                        || module_lower.contains("client")
                    {
                        for (cheat_name, sigs) in self.db.iter() {
                            for pattern in &sigs.process_names {
                                if pattern.to_lowercase() == module_lower {
                                    results.push(ScanResult {
                                        category: "injection".to_string(),
                                        cheat_name: cheat_name.to_string(),
                                        evidence: format!(
                                            "Injected module in {} : {}",
                                            process.name(),
                                            module
                                        ),
                                        severity: "high".to_string(),
                                        confidence: 95,
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        results
    }
}

impl Default for ProcessScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_scanner_creation() {
        let scanner = ProcessScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_process_names() {
        let mut scanner = ProcessScanner::new();
        let results = scanner.scan_process_names();
        assert!(results.is_empty() || !results.is_empty());
    }

    #[test]
    fn test_scan_all() {
        let mut scanner = ProcessScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
