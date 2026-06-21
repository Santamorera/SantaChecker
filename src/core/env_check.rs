use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
pub enum EnvironmentType {
    Native,
    VirtualMachine(VmType),
    Sandbox(SandboxType),
    Emulator(EmulatorType),
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub enum VmType {
    VMware,
    VirtualBox,
    HyperV,
    Qemu,
    Kvm,
    Parallels,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SandboxType {
    Sandboxie,
    Cuckoo,
    AnyRun,
    JoeBox,
    ThreatGrid,
}

#[derive(Clone, Debug, PartialEq)]
pub enum EmulatorType {
    Wine,
    DosBox,
    QemuUser,
}

#[derive(Clone, Debug)]
pub struct EnvironmentCheckResult {
    pub environment: EnvironmentType,
    pub is_safe: bool,
    pub details: Vec<String>,
    pub recommended_action: String,
}

pub struct EnvironmentChecker {
    cache: Option<EnvironmentCheckResult>,
}

impl EnvironmentChecker {
    pub fn new() -> Self {
        Self {
            cache: None,
        }
    }

    pub fn full_check(&mut self) -> EnvironmentCheckResult {
        if let Some(ref cached) = self.cache {
            return cached.clone();
        }

        let mut details = Vec::new();
        let mut environment = EnvironmentType::Native;

        if let Some(info) = self.check_vmware() {
            details.push(info);
            environment = EnvironmentType::VirtualMachine(VmType::VMware);
        }

        if let Some(info) = self.check_virtualbox() {
            details.push(info);
            environment = EnvironmentType::VirtualMachine(VmType::VirtualBox);
        }

        if let Some(info) = self.check_hyperv() {
            details.push(info);
            environment = EnvironmentType::VirtualMachine(VmType::HyperV);
        }

        if let Some(info) = self.check_qemu() {
            details.push(info);
            environment = EnvironmentType::VirtualMachine(VmType::Qemu);
        }

        if let Some(info) = self.check_sandboxie() {
            details.push(info);
            environment = EnvironmentType::Sandbox(SandboxType::Sandboxie);
        }

        if let Some(info) = self.check_cuckoo() {
            details.push(info);
            environment = EnvironmentType::Sandbox(SandboxType::Cuckoo);
        }

        if let Some(info) = self.check_wine() {
            details.push(info);
            environment = EnvironmentType::Emulator(EmulatorType::Wine);
        }

        if let Some(info) = self.check_suspicious_processes() {
            details.push(info);
        }

        if let Some(info) = self.check_cpu_cores() {
            details.push(info);
        }

        if let Some(info) = self.check_memory_size() {
            details.push(info);
        }

        let is_safe = environment == EnvironmentType::Native;

        let recommended_action = if is_safe {
            "Environment is safe. Proceeding.".to_string()
        } else {
            "Virtual environment detected. Native execution recommended.".to_string()
        };

        let result = EnvironmentCheckResult {
            environment,
            is_safe,
            details,
            recommended_action,
        };

        self.cache = Some(result.clone());
        result
    }

    fn check_vmware(&self) -> Option<String> {
        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{RegOpenKeyExA, HKEY_LOCAL_MACHINE};
            use winapi::um::winnt::KEY_READ;

            unsafe {
                let mut hkey = std::ptr::null_mut();
                let subkey = "SOFTWARE\\VMware, Inc.\\VMware Tools";

                let result = RegOpenKeyExA(
                    HKEY_LOCAL_MACHINE,
                    subkey.as_ptr() as *const i8,
                    0,
                    KEY_READ,
                    &mut hkey,
                );

                if result == 0 {
                    return Some("VMware Tools found in registry".to_string());
                }
            }
        }

        if let Ok(mac) = self.get_primary_mac() {
            let mac_prefix = mac[..8].to_uppercase();
            if mac_prefix == "00:0C:29" || mac_prefix == "00:50:56" {
                return Some(format!("VMware MAC address: {}", mac));
            }
        }

        None
    }

    fn check_virtualbox(&self) -> Option<String> {
        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{RegOpenKeyExA, HKEY_LOCAL_MACHINE};
            use winapi::um::winnt::KEY_READ;

            unsafe {
                let mut hkey = std::ptr::null_mut();
                let subkey = "SOFTWARE\\Oracle\\VirtualBox Guest Additions";

                let result = RegOpenKeyExA(
                    HKEY_LOCAL_MACHINE,
                    subkey.as_ptr() as *const i8,
                    0,
                    KEY_READ,
                    &mut hkey,
                );

                if result == 0 {
                    return Some("VirtualBox Guest Additions found".to_string());
                }
            }
        }

        if let Ok(mac) = self.get_primary_mac() {
            let mac_prefix = mac[..8].to_uppercase();
            if mac_prefix == "08:00:27" {
                return Some(format!("VirtualBox MAC address: {}", mac));
            }
        }

        None
    }

    fn check_hyperv(&self) -> Option<String> {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let result = std::arch::x86_64::__cpuid(0x40000000);
            if result.ebx == 0x7263694D && result.ecx == 0x666F736F && result.edx == 0x76482074 {
                return Some("Hyper-V hypervisor detected".to_string());
            }
        }

        None
    }

    fn check_qemu(&self) -> Option<String> {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let result = std::arch::x86_64::__cpuid(0x40000000);
            if result.ebx == 0x4B4D564B && result.ecx == 0x564B4D56 {
                return Some("KVM hypervisor detected".to_string());
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
                if cpuinfo.contains("QEMU") || cpuinfo.contains("KVM") {
                    return Some("QEMU/KVM found in /proc/cpuinfo".to_string());
                }
            }
        }

        None
    }

    fn check_sandboxie(&self) -> Option<String> {
        None
    }

    fn check_cuckoo(&self) -> Option<String> {
        #[cfg(target_os = "windows")]
        {
            let cuckoo_paths = [
                "C:\\agent.py",
                "C:\\DllLoader.exe",
                "C:\\inject.exe",
            ];

            for path in &cuckoo_paths {
                if std::path::Path::new(path).exists() {
                    return Some(format!("Cuckoo Sandbox found: {}", path));
                }
            }
        }

        None
    }

    fn check_wine(&self) -> Option<String> {
        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{RegOpenKeyExA, HKEY_LOCAL_MACHINE};
            use winapi::um::winnt::KEY_READ;

            unsafe {
                let mut hkey = std::ptr::null_mut();
                let subkey = "SOFTWARE\\Wine";

                let result = RegOpenKeyExA(
                    HKEY_LOCAL_MACHINE,
                    subkey.as_ptr() as *const i8,
                    0,
                    KEY_READ,
                    &mut hkey,
                );

                if result == 0 {
                    return Some("WINE found in registry".to_string());
                }
            }
        }

        None
    }

    fn check_suspicious_processes(&self) -> Option<String> {
        None
    }

    fn check_cpu_cores(&self) -> Option<String> {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        if cores <= 2 {
            return Some(format!(
                "Suspiciously low CPU cores: {} (possible VM)",
                cores
            ));
        }

        None
    }

    fn check_memory_size(&self) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
                for line in meminfo.lines() {
                    if line.starts_with("MemTotal:") {
                        if let Some(kb_str) = line.split_whitespace().nth(1) {
                            if let Ok(kb) = kb_str.parse::<u64>() {
                                let mb = kb / 1024;
                                if mb < 2048 {
                                    return Some(format!(
                                        "Suspiciously low memory: {}MB (possible VM)",
                                        mb
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }

    fn get_primary_mac(&self) -> Result<String, String> {
        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("getmac")
                .args(["/fo", "csv", "/nh"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .map(|s| {
                    let lines: Vec<&str> = s.lines().collect();
                    if let Some(first) = lines.first() {
                        let parts: Vec<&str> = first.split(',').collect();
                        if parts.len() >= 2 {
                            return parts[1].trim_matches('"').trim().to_string();
                        }
                    }
                    String::new()
                })
                .map_err(|e| e.to_string())
        }

        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/sys/class/net/eth0/address")
                .map(|s| s.trim().to_string())
                .map_err(|e| e.to_string())
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Err("Not supported".to_string())
        }
    }
}

impl Default for EnvironmentChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_env_checker_creation() {
        let checker = EnvironmentChecker::new();
        assert!(checker.cache.is_none());
    }

    #[test]
    fn test_full_check() {
        let mut checker = EnvironmentChecker::new();
        let result = checker.full_check();
        assert!(!result.details.is_empty() || result.is_safe);
    }

    #[test]
    fn test_check_caching() {
        let mut checker = EnvironmentChecker::new();
        let result1 = checker.full_check();
        let result2 = checker.full_check();
        assert_eq!(result1.is_safe, result2.is_safe);
    }

    #[test]
    fn test_environment_type() {
        assert_ne!(EnvironmentType::Native, EnvironmentType::Unknown);
    }
}
