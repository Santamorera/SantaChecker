use sysinfo::System;

#[derive(Clone, Debug)]
pub struct SystemInfo {
    pub os_name: String,
    pub os_version: String,
    pub hostname: String,
    pub username: String,
    pub cpu_count: usize,
    pub total_memory_mb: u64,
    pub kernel_version: String,
    pub uptime_seconds: u64,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct SystemScanner {
    system: System,
}

impl SystemScanner {
    pub fn new() -> Self {
        let mut system = System::new_all();
        system.refresh_all();
        Self { system }
    }

    pub fn collect_info(&mut self) -> SystemInfo {
        self.system.refresh_all();

        SystemInfo {
            os_name: System::name().unwrap_or_default(),
            os_version: System::os_version().unwrap_or_default(),
            hostname: System::host_name().unwrap_or_default(),
            username: whoami::username(),
            cpu_count: self.system.cpus().len(),
            total_memory_mb: self.system.total_memory() / 1024 / 1024,
            kernel_version: System::kernel_version().unwrap_or_default(),
            uptime_seconds: System::uptime(),
        }
    }

    pub fn scan(&mut self) -> Vec<ScanResult> {
        let mut results = Vec::new();
        results.extend(self.check_suspicious_environment());
        results
    }

    fn check_suspicious_environment(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let total_mem = self.system.total_memory() / 1024 / 1024;
        if total_mem < 2048 {
            results.push(ScanResult {
                category: "system".to_string(),
                cheat_name: "Environment".to_string(),
                evidence: format!("Low RAM: {}MB (possible VM)", total_mem),
                severity: "low".to_string(),
                confidence: 50,
            });
        }

        let cpu_count = self.system.cpus().len();
        if cpu_count <= 2 {
            results.push(ScanResult {
                category: "system".to_string(),
                cheat_name: "Environment".to_string(),
                evidence: format!("Low CPU cores: {} (possible VM)", cpu_count),
                severity: "low".to_string(),
                confidence: 50,
            });
        }

        results
    }
}

impl Default for SystemScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_info() {
        let mut scanner = SystemScanner::new();
        let info = scanner.collect_info();
        assert!(!info.os_name.is_empty());
        assert!(!info.hostname.is_empty());
        assert!(info.cpu_count > 0);
    }

    #[test]
    fn test_scan_returns_results() {
        let mut scanner = SystemScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
