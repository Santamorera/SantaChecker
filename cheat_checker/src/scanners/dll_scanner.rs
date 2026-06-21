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

pub struct DllScanner {
    db: CheatDatabase,
}

impl DllScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let tool_dirs = self.get_suspicious_dirs();

        for dir in &tool_dirs {
            if dir.exists() {
                let dir_name = dir.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();

                let has_dlls = self.has_dll_files(dir);

                let severity = if has_dlls {
                    "high".to_string()
                } else {
                    "medium".to_string()
                };

                let evidence = if has_dlls {
                    format!("Detected potentially suspicious tool with DLLs: {}", dir_name)
                } else {
                    format!("Detected potentially suspicious tool: {}", dir_name)
                };

                results.push(ScanResult {
                    category: "dll_scanner".to_string(),
                    cheat_name: "SuspiciousTool".to_string(),
                    evidence,
                    severity,
                    confidence: 75,
                });

                let dll_results = self.scan_dlls_in_dir(dir, &dir_name);
                results.extend(dll_results);
            }
        }

        results.extend(self.scan_program_files());

        results.extend(self.scan_java_dll_injection());

        results
    }

    fn get_suspicious_dirs(&self) -> Vec<std::path::PathBuf> {
        let mut dirs = Vec::new();

        let program_files = vec![
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string()),
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string()),
            std::env::var("LOCALAPPDATA").unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".to_string()),
            std::env::var("APPDATA").unwrap_or_else(|_| r"C:\Users\Default\AppData\Roaming".to_string()),
        ];

        let tool_names = vec![
            "Process Hacker", "Process Hacker 2", "Process Hacker 3",
            "ProcessHacker", "ProcessHacker2", "ProcessHacker3",
            "Cheat Engine", "CheatEngine",
            "x64dbg", "x32dbg",
            "IDA Pro", "IDA",
            "ExtremeDumper", "MegaDumper", "CodeCracker",
        ];

        for pf in &program_files {
            for tool in &tool_names {
                let path = Path::new(pf).join(tool);
                if path.exists() {
                    dirs.push(path);
                }
            }
        }

        let whitelisted_names = vec![
            "easyanticheat", "easyanticheat_eos", "beef",
            "battleye", "nvec", "vanguard",
        ];

        for pf in &program_files {
            let pf_path = Path::new(pf);
            if pf_path.exists() {
                if let Ok(entries) = std::fs::read_dir(pf_path) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_lowercase();
                        let suspicious_keywords = vec!["hack", "cheat", "inject", "trainer"];
                        let mut is_whitelisted = false;
                        for wl in &whitelisted_names {
                            if name.contains(wl) {
                                is_whitelisted = true;
                                break;
                            }
                        }
                        if is_whitelisted {
                            continue;
                        }
                        for keyword in suspicious_keywords {
                            if name.contains(keyword) {
                                dirs.push(entry.path());
                                break;
                            }
                        }
                    }
                }
            }
        }

        dirs
    }

    fn has_dll_files(&self, dir: &Path) -> bool {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(ext) = path.extension() {
                        if ext.to_string_lossy().to_lowercase() == "dll" {
                            return true;
                        }
                    }
                }
                if path.is_dir() {
                    if self.has_dll_files(&path) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn scan_dlls_in_dir(&self, dir: &Path, dir_name: &str) -> Vec<ScanResult> {
        let mut results = Vec::new();

        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(ext) = path.extension() {
                        if ext.to_string_lossy().to_lowercase() == "dll" {
                            let file_name = path.file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_string();

                            let file_size = std::fs::metadata(&path)
                                .map(|m| m.len())
                                .unwrap_or(0);

                            let severity = if file_size > 10 * 1024 * 1024 {
                                "high".to_string()
                            } else {
                                "medium".to_string()
                            };

                            results.push(ScanResult {
                                category: "dll_scanner".to_string(),
                                cheat_name: "SuspiciousDLL".to_string(),
                                evidence: format!(
                                    "DLL in {}: {} ({} bytes)",
                                    dir_name, file_name, file_size
                                ),
                                severity,
                                confidence: 70,
                            });
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_program_files(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let program_files_dirs = vec![
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string()),
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string()),
        ];

        for pf in &program_files_dirs {
            let pf_path = Path::new(pf);
            if !pf_path.exists() {
                continue;
            }

            if let Ok(entries) = std::fs::read_dir(pf_path) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    let entry_path = entry.path().to_string_lossy().to_lowercase();

                    if SystemWhitelist::is_whitelisted_path(&entry_path) {
                        continue;
                    }

                    for (cheat_name, sigs) in self.db.iter() {
                        for pattern in &sigs.suspicious_tools {
                            let pattern_lower = pattern.to_lowercase();
                            let pattern_name = Path::new(&pattern_lower)
                                .file_stem()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_string();

                            if name.contains(&pattern_name) {
                                results.push(ScanResult {
                                    category: "dll_scanner".to_string(),
                                    cheat_name: cheat_name.to_string(),
                                    evidence: format!(
                                        "Detected potentially suspicious tool: {}",
                                        entry.file_name().to_string_lossy()
                                    ),
                                    severity: "high".to_string(),
                                    confidence: 80,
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

    fn scan_java_dll_injection(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("tasklist")
            .args(["/v", "/fo", "csv"])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout);

            let mut java_found = false;
            for line in stdout.lines() {
                let line_lower = line.to_lowercase();
                if line_lower.contains("java") || line_lower.contains("javaw") {
                    java_found = true;
                    break;
                }
            }

            if java_found {
                let module_output = std::process::Command::new("tasklist")
                    .args(["/m", "/fi", "imagename eq java.exe"])
                    .output();

                if let Ok(mod_out) = module_output {
                    let mod_stdout = String::from_utf8_lossy(&mod_out.stdout).to_lowercase();

                    let suspicious_dlls = vec![
                        "inject", "hook", "detour", "remote",
                        "debug", "hack", "cheat", "exploit",
                    ];

                    for dll in suspicious_dlls {
                        if mod_stdout.contains(dll) {
                            results.push(ScanResult {
                                category: "dll_scanner".to_string(),
                                cheat_name: "DLLInjection".to_string(),
                                evidence: format!(
                                    "Suspicious DLL loaded in java.exe: {}",
                                    dll
                                ),
                                severity: "critical".to_string(),
                                confidence: 95,
                            });
                        }
                    }
                }
            }
        }

        results
    }
}

impl Default for DllScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dll_scanner_creation() {
        let scanner = DllScanner::new();
        assert_eq!(scanner.db.len(), 66);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = DllScanner::new();
        let _results = scanner.scan();
    }
}
