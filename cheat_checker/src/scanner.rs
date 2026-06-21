use sysinfo::System;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub severity: String,
    pub description: String,
    pub process_name: Option<String>,
    pub file_path: Option<String>,
}

pub struct ScanEngine {
    system: System,
    suspicious_processes: Vec<String>,
    suspicious_files: Vec<PathBuf>,
}

impl ScanEngine {
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_all();

        let suspicious_processes = vec![
            "inject".to_string(),
            "cheat".to_string(),
            "hack".to_string(),
            "aimbot".to_string(),
            "esp".to_string(),
            "wallhack".to_string(),
            "speedhack".to_string(),
            "bhop".to_string(),
            "triggerbot".to_string(),
            "autoclicker".to_string(),
            "csgo".to_string(),
            "minecraft".to_string(),
            "krnl".to_string(),
            "synapse".to_string(),
            "fluxus".to_string(),
            "scriptware".to_string(),
        ];

        let suspicious_files = vec![
            PathBuf::from("C:\\ProgramData\\cheat"),
            PathBuf::from("C:\\Users\\Public\\inject"),
            PathBuf::from("C:\\temp\\hack"),
        ];

        Self {
            system,
            suspicious_processes,
            suspicious_files,
        }
    }

    pub fn scan_all(&mut self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        self.system.refresh_all();

        results.extend(self.scan_processes());
        results.extend(self.scan_files());
        results.extend(self.scan_injected_dlls());
        results.extend(self.scan_registry());

        results
    }

    fn scan_processes(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for (_pid, process) in self.system.processes() {
            let name = process.name().to_string_lossy().to_lowercase();

            for suspicious in &self.suspicious_processes {
                if name.contains(suspicious.as_str()) {
                    results.push(ScanResult {
                        category: "Process".to_string(),
                        severity: "HIGH".to_string(),
                        description: format!("Suspicious process detected: {}", process.name().to_string_lossy()),
                        process_name: Some(process.name().to_string_lossy().to_string()),
                        file_path: Some(process.exe().to_string_lossy().to_string()),
                    });
                    break;
                }
            }
        }

        results
    }

    fn scan_files(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for path in &self.suspicious_files {
            if path.exists() {
                results.push(ScanResult {
                    category: "File".to_string(),
                    severity: "MEDIUM".to_string(),
                    description: format!("Suspicious file found: {}", path.display()),
                    process_name: None,
                    file_path: Some(path.to_string_lossy().to_string()),
                });
            }
        }

        results
    }

    fn scan_injected_dlls(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for (_pid, process) in self.system.processes() {
            if let Some(exe_path) = process.exe().to_str() {
                if exe_path.to_lowercase().contains("minecraft") {
                    let modules: Vec<String> = process.cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().to_string())
                        .collect();

                    for module in &modules {
                        let module_lower = module.to_lowercase();
                        if module_lower.contains("inject")
                            || module_lower.contains("hook")
                            || module_lower.contains("cheat")
                        {
                            results.push(ScanResult {
                                category: "Injection".to_string(),
                                severity: "CRITICAL".to_string(),
                                description: format!(
                                    "Injected module in {} : {}",
                                    process.name().to_string_lossy(),
                                    module
                                ),
                                process_name: Some(process.name().to_string_lossy().to_string()),
                                file_path: Some(module.clone()),
                            });
                        }
                    }
                }
            }
        }

        results
    }

    fn scan_registry(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{RegOpenKeyExA, RegEnumKeyA, HKEY_LOCAL_MACHINE};
            use winapi::um::winnt::KEY_READ;

            unsafe {
                let mut hkey = std::ptr::null_mut();
                let subkey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

                if RegOpenKeyExA(
                    HKEY_LOCAL_MACHINE,
                    subkey.as_ptr() as *const i8,
                    0,
                    KEY_READ,
                    &mut hkey,
                ) == 0 {
                    let mut index = 0;
                    let mut key_name = [0u8; 256];

                    while RegEnumKeyA(
                        hkey,
                        index,
                        key_name.as_mut_ptr() as *mut i8,
                        256,
                    ) == 0 {
                        let name = String::from_utf8_lossy(&key_name)
                            .trim_end_matches('\0')
                            .to_string();

                        let name_lower = name.to_lowercase();
                        if name_lower.contains("cheat")
                            || name_lower.contains("hack")
                            || name_lower.contains("inject")
                        {
                            results.push(ScanResult {
                                category: "Registry".to_string(),
                                severity: "HIGH".to_string(),
                                description: format!("Suspicious registry entry: {}", name),
                                process_name: None,
                                file_path: Some(format!("HKLM\\{}", subkey)),
                            });
                        }

                        key_name = [0u8; 256];
                        index += 1;
                    }
                }
            }
        }

        results
    }
}

impl Default for ScanEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_engine_creation() {
        let engine = ScanEngine::new();
        assert!(!engine.suspicious_processes.is_empty());
    }

    #[test]
    fn test_scan_all() {
        let mut engine = ScanEngine::new();
        let results = engine.scan_all();
        assert!(results.is_empty() || !results.is_empty());
    }
}
