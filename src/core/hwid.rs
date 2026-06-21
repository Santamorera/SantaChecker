pub const HWID_SIZE: usize = 32;

const SEPARATOR: &str = "|";

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HwidComponents {
    pub cpu_id: Option<String>,
    pub mac_address: Option<String>,
    pub disk_serial: Option<String>,
    pub motherboard_uuid: Option<String>,
    pub hostname: Option<String>,
    pub windows_product_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HardwareId {
    pub hwid_hex: String,
    pub hwid_bytes: [u8; HWID_SIZE],
    pub components: HwidComponents,
    pub weight: u32,
}

#[derive(Clone, Debug)]
pub struct SystemInfoCollection {
    pub components: HwidComponents,
    pub errors: Vec<String>,
    pub success_count: u32,
}

pub struct HwidManager {
    cached_hwid: Option<HardwareId>,
    verification_count: u64,
}

impl HardwareId {
    pub fn from_components(components: HwidComponents) -> Self {
        let combined = Self::combine_components(&components);
        let hwid_bytes = Self::compute_hash(&combined);
        let hwid_hex = hex::encode(&hwid_bytes);
        let weight = Self::count_components(&components);

        Self {
            hwid_hex,
            hwid_bytes,
            components,
            weight,
        }
    }

    fn combine_components(components: &HwidComponents) -> String {
        let mut parts = Vec::new();

        if let Some(ref cpu) = components.cpu_id {
            parts.push(format!("CPU:{}", cpu));
        }
        if let Some(ref mac) = components.mac_address {
            parts.push(format!("MAC:{}", mac));
        }
        if let Some(ref disk) = components.disk_serial {
            parts.push(format!("DISK:{}", disk));
        }
        if let Some(ref mb) = components.motherboard_uuid {
            parts.push(format!("MB:{}", mb));
        }
        if let Some(ref host) = components.hostname {
            parts.push(format!("HOST:{}", host));
        }
        if let Some(ref win_id) = components.windows_product_id {
            parts.push(format!("WIN:{}", win_id));
        }

        parts.join(SEPARATOR)
    }

    fn compute_hash(data: &str) -> [u8; HWID_SIZE] {
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(data.as_bytes());
        let result = hasher.finalize();
        let mut bytes = [0u8; HWID_SIZE];
        bytes.copy_from_slice(&result);
        bytes
    }

    fn count_components(components: &HwidComponents) -> u32 {
        let mut count = 0;
        if components.cpu_id.is_some() { count += 1; }
        if components.mac_address.is_some() { count += 1; }
        if components.disk_serial.is_some() { count += 1; }
        if components.motherboard_uuid.is_some() { count += 1; }
        if components.hostname.is_some() { count += 1; }
        if components.windows_product_id.is_some() { count += 1; }
        count
    }

    pub fn is_valid(&self) -> bool {
        self.weight >= 2 && self.hwid_hex.len() == HWID_SIZE * 2
    }

    pub fn fuzzy_match(&self, other: &HardwareId, threshold: f64) -> bool {
        let matching_bytes = self.hwid_bytes.iter()
            .zip(other.hwid_bytes.iter())
            .filter(|(a, b)| a == b)
            .count();

        let similarity = matching_bytes as f64 / HWID_SIZE as f64;
        similarity >= threshold
    }
}

impl HwidManager {
    pub fn new() -> Self {
        Self {
            cached_hwid: None,
            verification_count: 0,
        }
    }

    pub fn collect_system_info(&self) -> SystemInfoCollection {
        let mut components = HwidComponents::default();
        let mut errors = Vec::new();
        let mut success_count = 0;

        match self.get_cpu_id() {
            Ok(id) => {
                components.cpu_id = Some(id);
                success_count += 1;
            }
            Err(e) => errors.push(format!("CPU ID: {}", e)),
        }

        match self.get_mac_address() {
            Ok(mac) => {
                components.mac_address = Some(mac);
                success_count += 1;
            }
            Err(e) => errors.push(format!("MAC: {}", e)),
        }

        match self.get_disk_serial() {
            Ok(serial) => {
                components.disk_serial = Some(serial);
                success_count += 1;
            }
            Err(e) => errors.push(format!("Disk serial: {}", e)),
        }

        match self.get_motherboard_uuid() {
            Ok(uuid) => {
                components.motherboard_uuid = Some(uuid);
                success_count += 1;
            }
            Err(e) => errors.push(format!("Motherboard UUID: {}", e)),
        }

        match self.get_hostname() {
            Ok(name) => {
                components.hostname = Some(name);
                success_count += 1;
            }
            Err(e) => errors.push(format!("Hostname: {}", e)),
        }

        #[cfg(target_os = "windows")]
        match self.get_windows_product_id() {
            Ok(id) => {
                components.windows_product_id = Some(id);
                success_count += 1;
            }
            Err(e) => errors.push(format!("Windows Product ID: {}", e)),
        }

        SystemInfoCollection {
            components,
            errors,
            success_count,
        }
    }

    pub fn get_full_hwid(&mut self) -> HardwareId {
        if let Some(ref cached) = self.cached_hwid {
            return cached.clone();
        }

        let collection = self.collect_system_info();
        let hwid = HardwareId::from_components(collection.components);
        self.cached_hwid = Some(hwid.clone());
        hwid
    }

    pub fn verify_hwid(&mut self, expected_hwid: &str) -> bool {
        let current = self.get_full_hwid();
        self.verification_count += 1;

        if current.hwid_hex == expected_hwid {
            return true;
        }

        if let Ok(expected_bytes) = hex::decode(expected_hwid) {
            if expected_bytes.len() == HWID_SIZE {
                let expected = HardwareId {
                    hwid_hex: expected_hwid.to_string(),
                    hwid_bytes: {
                        let mut bytes = [0u8; HWID_SIZE];
                        bytes.copy_from_slice(&expected_bytes);
                        bytes
                    },
                    components: HwidComponents::default(),
                    weight: 0,
                };
                return current.fuzzy_match(&expected, 0.8);
            }
        }

        false
    }

    fn get_cpu_id(&self) -> Result<String, String> {
        #[cfg(target_os = "windows")]
        {
            self.run_wmic_command("cpu get ProcessorId")
        }

        #[cfg(target_os = "linux")]
        {
            let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
                .map_err(|e| format!("Failed to read /proc/cpuinfo: {}", e))?;
            for line in cpuinfo.lines() {
                if line.starts_with("Serial") || line.starts_with("model name") {
                    return Ok(line.split(':').nth(1).unwrap_or("").trim().to_string());
                }
            }
            Err("CPU ID not found".to_string())
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Err("Platform not supported".to_string())
        }
    }

    fn get_mac_address(&self) -> Result<String, String> {
        #[cfg(target_os = "windows")]
        {
            self.run_command_output("getmac /fo csv /nh")
                .and_then(|output| {
                    let lines: Vec<&str> = output.lines().collect();
                    if let Some(first_line) = lines.first() {
                        let parts: Vec<&str> = first_line.split(',').collect();
                        if parts.len() >= 2 {
                            let mac = parts[1].trim_matches('"').trim().to_string();
                            if !mac.is_empty() && mac != "N/A" {
                                return Ok(mac);
                            }
                        }
                    }
                    Err("MAC address not found".to_string())
                })
        }

        #[cfg(target_os = "linux")]
        {
            let net_dir = std::path::Path::new("/sys/class/net");
            if net_dir.exists() {
                for entry in std::fs::read_dir(net_dir).map_err(|e| e.to_string())? {
                    let entry = entry.map_err(|e| e.to_string())?;
                    let iface = entry.file_name();
                    let iface_str = iface.to_string_lossy();

                    if iface_str == "lo" {
                        continue;
                    }

                    let mac_path = entry.path().join("address");
                    if let Ok(mac) = std::fs::read_to_string(&mac_path) {
                        let mac = mac.trim().to_string();
                        if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                            return Ok(mac);
                        }
                    }
                }
            }
            Err("MAC address not found".to_string())
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Err("Platform not supported".to_string())
        }
    }

    fn get_disk_serial(&self) -> Result<String, String> {
        #[cfg(target_os = "windows")]
        {
            self.run_wmic_command("diskdrive get SerialNumber")
        }

        #[cfg(target_os = "linux")]
        {
            self.run_command_output("lsblk -no SERIAL /dev/sda")
                .map(|s| s.trim().to_string())
                .or_else(|_| {
                    self.run_command_output("udevadm info --query=property --name=/dev/sda")
                        .and_then(|output| {
                            for line in output.lines() {
                                if line.starts_with("ID_SERIAL_SHORT=") {
                                    return Ok(line.split('=').nth(1).unwrap_or("").to_string());
                                }
                            }
                            Err("Serial not found".to_string())
                        })
                })
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Err("Platform not supported".to_string())
        }
    }

    fn get_motherboard_uuid(&self) -> Result<String, String> {
        #[cfg(target_os = "windows")]
        {
            self.run_wmic_command("csproduct get UUID")
        }

        #[cfg(target_os = "linux")]
        {
            self.run_command_output("cat /sys/class/dmi/id/product_uuid")
                .map(|s| s.trim().to_string())
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Err("Platform not supported".to_string())
        }
    }

    fn get_hostname(&self) -> Result<String, String> {
        hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .map_err(|e| format!("Failed to get hostname: {}", e))
    }

    #[cfg(target_os = "windows")]
    fn get_windows_product_id(&self) -> Result<String, String> {
        use winapi::um::winreg::{RegOpenKeyExA, RegQueryValueExA, HKEY_LOCAL_MACHINE};
        use winapi::um::winnt::KEY_READ;

        unsafe {
            let mut hkey = std::ptr::null_mut();
            let subkey = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0";
            let value_name = "ProductId";

            let result = RegOpenKeyExA(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr() as *const i8,
                0,
                KEY_READ,
                &mut hkey,
            );

            if result == 0 {
                let mut buffer = [0u8; 256];
                let mut buffer_size = 256;

                let result = RegQueryValueExA(
                    hkey,
                    value_name.as_ptr() as *const i8,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr(),
                    &mut buffer_size,
                );

                if result == 0 {
                    let value = std::ffi::CStr::from_ptr(buffer.as_ptr() as *const i8);
                    return Ok(value.to_string_lossy().to_string());
                }
            }

            Err("Windows Product ID not found".to_string())
        }
    }

    #[cfg(target_os = "windows")]
    fn run_wmic_command(&self, args: &str) -> Result<String, String> {
        let output = std::process::Command::new("wmic")
            .args(args.split_whitespace())
            .output()
            .map_err(|e| format!("Failed to run wmic: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let lines: Vec<&str> = stdout.lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && *l != "SerialNumber" && *l != "UUID" && *l != "ProcessorId")
            .collect();

        if let Some(value) = lines.first() {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Ok(value);
            }
        }

        Err(format!("WMIC: value not found for {}", args))
    }

    fn run_command_output(&self, command: &str) -> Result<String, String> {
        let parts: Vec<&str> = command.split_whitespace().collect();
        if parts.is_empty() {
            return Err("Empty command".to_string());
        }

        let output = std::process::Command::new(parts[0])
            .args(&parts[1..])
            .output()
            .map_err(|e| format!("Command execution error: {}", e))?;

        String::from_utf8(output.stdout)
            .map_err(|e| format!("UTF-8 error: {}", e))
    }
}

impl Default for HwidManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hwid_creation() {
        let components = HwidComponents {
            cpu_id: Some("test-cpu-id".to_string()),
            mac_address: Some("AA:BB:CC:DD:EE:FF".to_string()),
            disk_serial: Some("DISK123".to_string()),
            motherboard_uuid: Some("UUID-1234".to_string()),
            hostname: Some("TEST-PC".to_string()),
            windows_product_id: None,
        };

        let hwid = HardwareId::from_components(components);
        assert!(hwid.is_valid());
        assert_eq!(hwid.hwid_hex.len(), HWID_SIZE * 2);
        assert_eq!(hwid.weight, 5);
    }

    #[test]
    fn test_hwid_deterministic() {
        let components = HwidComponents {
            cpu_id: Some("same-id".to_string()),
            mac_address: None,
            disk_serial: None,
            motherboard_uuid: None,
            hostname: None,
            windows_product_id: None,
        };

        let hwid1 = HardwareId::from_components(components.clone());
        let hwid2 = HardwareId::from_components(components);
        assert_eq!(hwid1.hwid_hex, hwid2.hwid_hex);
    }

    #[test]
    fn test_hwid_different_inputs() {
        let comp1 = HwidComponents {
            cpu_id: Some("id1".to_string()),
            mac_address: None,
            disk_serial: None,
            motherboard_uuid: None,
            hostname: None,
            windows_product_id: None,
        };

        let comp2 = HwidComponents {
            cpu_id: Some("id2".to_string()),
            mac_address: None,
            disk_serial: None,
            motherboard_uuid: None,
            hostname: None,
            windows_product_id: None,
        };

        let hwid1 = HardwareId::from_components(comp1);
        let hwid2 = HardwareId::from_components(comp2);
        assert_ne!(hwid1.hwid_hex, hwid2.hwid_hex);
    }

    #[test]
    fn test_hwid_manager_creation() {
        let manager = HwidManager::new();
        assert!(manager.cached_hwid.is_none());
    }

    #[test]
    fn test_hwid_verification() {
        let mut manager = HwidManager::new();
        let hwid = manager.get_full_hwid();
        assert!(manager.verify_hwid(&hwid.hwid_hex));
        assert!(!manager.verify_hwid("0000000000000000000000000000000000000000000000000000000000000000"));
    }
}
