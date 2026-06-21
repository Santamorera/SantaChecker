pub struct SystemInfo {
    pub os_name: String,
    pub os_version: String,
    pub hostname: String,
    pub username: String,
    pub cpu_count: usize,
    pub total_memory_mb: u64,
}

impl SystemInfo {
    pub fn collect() -> Self {
        Self {
            os_name: Self::get_os_name(),
            os_version: Self::get_os_version(),
            hostname: Self::get_hostname(),
            username: Self::get_username(),
            cpu_count: Self::get_cpu_count(),
            total_memory_mb: Self::get_total_memory_mb(),
        }
    }

    fn get_os_name() -> String {
        std::env::consts::OS.to_string()
    }

    fn get_os_version() -> String {
        #[cfg(target_os = "windows")]
        {
            std::env::var("OS").unwrap_or_else(|_| "Unknown".to_string())
        }

        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/etc/os-release")
                .map(|s| {
                    s.lines()
                        .find(|l| l.starts_with("PRETTY_NAME="))
                        .and_then(|l| l.split('=').nth(1))
                        .unwrap_or("Linux")
                        .trim_matches('"')
                        .to_string()
                })
                .unwrap_or_else(|_| "Linux".to_string())
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            "Unknown".to_string()
        }
    }

    fn get_hostname() -> String {
        hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "Unknown".to_string())
    }

    fn get_username() -> String {
        std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "Unknown".to_string())
    }

    fn get_cpu_count() -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }

    fn get_total_memory_mb() -> u64 {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("MemTotal:"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|kb| kb / 1024)
                })
                .unwrap_or(0)
        }

        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    pub fn to_string(&self) -> String {
        format!(
            "OS: {} {}\nHostname: {}\nUser: {}\nCPU cores: {}\nMemory: {} MB",
            self.os_name, self.os_version, self.hostname, self.username,
            self.cpu_count, self.total_memory_mb
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_info_collection() {
        let info = SystemInfo::collect();
        assert!(!info.os_name.is_empty());
        assert!(!info.hostname.is_empty());
        assert!(info.cpu_count > 0);
    }

    #[test]
    fn test_to_string() {
        let info = SystemInfo::collect();
        let s = info.to_string();
        assert!(s.contains("OS:"));
        assert!(s.contains("Hostname:"));
    }
}
