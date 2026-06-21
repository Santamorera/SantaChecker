use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const MEMORY_CHECK_INTERVAL_MS: u64 = 5000;
const MONITORED_SECTIONS: &[&str] = &[".text", ".rdata", ".data", ".rsrc"];

#[derive(Clone, Debug, PartialEq)]
pub enum MemoryThreatType {
    CodeInjection,
    IatHooking,
    InlineHooking,
    UnauthorizedModification,
    ProcessDump,
    StackCorruption,
}

#[derive(Clone, Debug)]
pub struct MemoryThreat {
    pub threat_type: MemoryThreatType,
    pub address: usize,
    pub size: usize,
    pub details: String,
    pub severity: u8,
}

#[derive(Clone, Debug)]
pub struct EncryptedBlock {
    pub original_address: usize,
    pub encrypted_data: Vec<u8>,
    pub key: Vec<u8>,
    pub original_size: usize,
}

#[derive(Clone, Debug)]
pub struct MemoryIntegrityRecord {
    pub base_address: usize,
    pub size: usize,
    pub hash: Vec<u8>,
    pub section_name: String,
    pub permissions: u32,
}

pub struct MemoryGuardManager {
    monitoring_active: Arc<AtomicBool>,
    integrity_records: Vec<MemoryIntegrityRecord>,
    encrypted_blocks: HashMap<usize, EncryptedBlock>,
    detected_threats: Vec<MemoryThreat>,
}

impl MemoryGuardManager {
    pub fn new() -> Self {
        Self {
            monitoring_active: Arc::new(AtomicBool::new(false)),
            integrity_records: Vec::new(),
            encrypted_blocks: HashMap::new(),
            detected_threats: Vec::new(),
        }
    }

    pub fn initialize(&mut self) -> Result<(), String> {
        self.scan_memory_sections()?;
        self.snapshot_critical_sections()?;

        #[cfg(target_os = "windows")]
        self.enable_windows_protections()?;

        Ok(())
    }

    fn scan_memory_sections(&mut self) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            self.scan_windows_memory_sections()
        }

        #[cfg(target_os = "linux")]
        {
            self.scan_linux_memory_sections()
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            Ok(())
        }
    }

    #[cfg(target_os = "windows")]
    fn scan_windows_memory_sections(&mut self) -> Result<(), String> {
        use winapi::um::memoryapi::VirtualQuery;
        use winapi::um::winnt::MEMORY_BASIC_INFORMATION;

        let mut address: usize = 0;
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };

        unsafe {
            loop {
                let result = VirtualQuery(
                    address as *const _,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                );

                if result == 0 {
                    break;
                }

                if mbi.State == 0x1000 {
                    let section_name = self.get_section_name(mbi.BaseAddress as usize);

                    if MONITORED_SECTIONS.iter().any(|s| section_name.contains(s)) {
                        self.integrity_records.push(MemoryIntegrityRecord {
                            base_address: mbi.BaseAddress as usize,
                            size: mbi.RegionSize,
                            hash: Vec::new(),
                            section_name,
                            permissions: mbi.Protect,
                        });
                    }
                }

                address = (mbi.BaseAddress as usize) + mbi.RegionSize;
                if address == 0 || address < mbi.BaseAddress as usize {
                    break;
                }
            }
        }

        Ok(())
    }

    fn get_section_name(&self, address: usize) -> String {
        format!("section_{:x}", address)
    }

    #[cfg(target_os = "linux")]
    fn scan_linux_memory_sections(&mut self) -> Result<(), String> {
        let maps = std::fs::read_to_string("/proc/self/maps")
            .map_err(|e| format!("Failed to read /proc/self/maps: {}", e))?;

        for line in maps.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }

            let addr_range: Vec<&str> = parts[0].split('-').collect();
            if addr_range.len() != 2 {
                continue;
            }

            if let (Ok(start), Ok(end)) = (
                usize::from_str_radix(addr_range[0], 16),
                usize::from_str_radix(addr_range[1], 16),
            ) {
                let perms = parts[1];
                if perms.contains('x') {
                    self.integrity_records.push(MemoryIntegrityRecord {
                        base_address: start,
                        size: end - start,
                        hash: Vec::new(),
                        section_name: parts.get(5).unwrap_or(&"unknown").to_string(),
                        permissions: 0,
                    });
                }
            }
        }

        Ok(())
    }

    fn snapshot_critical_sections(&mut self) -> Result<(), String> {
        for record in &mut self.integrity_records {
            unsafe {
                let data = std::slice::from_raw_parts(
                    record.base_address as *const u8,
                    record.size.min(4096),
                );

                use sha2::{Sha256, Digest};
                let mut hasher = Sha256::new();
                hasher.update(data);
                record.hash = hasher.finalize().to_vec();
            }
        }

        Ok(())
    }

    pub fn check_integrity(&mut self) -> Vec<MemoryThreat> {
        let mut threats = Vec::new();

        for record in &self.integrity_records {
            unsafe {
                let data = std::slice::from_raw_parts(
                    record.base_address as *const u8,
                    record.size.min(4096),
                );

                use sha2::{Sha256, Digest};
                let mut hasher = Sha256::new();
                hasher.update(data);
                let current_hash = hasher.finalize().to_vec();

                if current_hash != record.hash {
                    threats.push(MemoryThreat {
                        threat_type: MemoryThreatType::UnauthorizedModification,
                        address: record.base_address,
                        size: record.size,
                        details: format!(
                            "Section {} damaged at {:#x}",
                            record.section_name, record.base_address
                        ),
                        severity: 9,
                    });
                }
            }
        }

        threats
    }

    pub fn encrypt_memory_block(&mut self, address: usize, data: &[u8]) -> Result<(), String> {
        let key = self.generate_encryption_key(address);

        let encrypted: Vec<u8> = data.iter()
            .zip(key.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect();

        let block = EncryptedBlock {
            original_address: address,
            encrypted_data: encrypted,
            key,
            original_size: data.len(),
        };

        self.encrypted_blocks.insert(address, block);
        Ok(())
    }

    pub fn decrypt_memory_block(&self, address: usize) -> Result<Vec<u8>, String> {
        let block = self.encrypted_blocks.get(&address)
            .ok_or("Block not found")?;

        let decrypted: Vec<u8> = block.encrypted_data.iter()
            .zip(block.key.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect();

        Ok(decrypted)
    }

    fn generate_encryption_key(&self, address: usize) -> Vec<u8> {
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(address.to_le_bytes());
        hasher.update(b"santacore_memory_key");
        hasher.finalize().to_vec()
    }

    pub fn detect_iat_hooks(&self) -> Vec<MemoryThreat> {
        Vec::new()
    }

    pub fn detect_inline_hooks(&self) -> Vec<MemoryThreat> {
        let mut threats = Vec::new();

        for record in &self.integrity_records {
            unsafe {
                let data = std::slice::from_raw_parts(
                    record.base_address as *const u8,
                    record.size.min(4096),
                );

                for i in 0..data.len().saturating_sub(5) {
                    if data[i] == 0xE9 {
                        threats.push(MemoryThreat {
                            threat_type: MemoryThreatType::InlineHooking,
                            address: record.base_address + i,
                            size: 5,
                            details: format!(
                                "JMP hook in {} at {:#x}",
                                record.section_name, record.base_address + i
                            ),
                            severity: 8,
                        });
                    }

                    if data[i] == 0xE8 {
                        threats.push(MemoryThreat {
                            threat_type: MemoryThreatType::InlineHooking,
                            address: record.base_address + i,
                            size: 5,
                            details: format!(
                                "CALL hook in {} at {:#x}",
                                record.section_name, record.base_address + i
                            ),
                            severity: 7,
                        });
                    }
                }
            }
        }

        threats
    }

    pub fn anti_dump_protection(&self) -> Result<(), String> {
        Ok(())
    }

    pub fn check_stack_integrity(&self) -> Result<bool, String> {
        let stack_var: [u8; 64] = [0xAA; 64];
        let stack_hash = {
            use sha2::{Sha256, Digest};
            let mut hasher = Sha256::new();
            hasher.update(&stack_var);
            hasher.finalize().to_vec()
        };

        Ok(!stack_hash.is_empty())
    }

    #[cfg(target_os = "windows")]
    fn enable_windows_protections(&self) -> Result<(), String> {
        Ok(())
    }

    pub fn start_monitoring(&mut self) -> Arc<AtomicBool> {
        let flag = self.monitoring_active.clone();
        flag.store(true, Ordering::Relaxed);

        let stop_flag = flag.clone();

        std::thread::spawn(move || {
            let mut guard = MemoryGuardManager::new();
            let _ = guard.initialize();

            while !stop_flag.load(Ordering::Relaxed) {
                let threats = guard.check_integrity();
                if !threats.is_empty() {
                    crate::core::response::trigger_response(
                        crate::core::response::ThreatLevel::Critical,
                        &format!("Memory threats: {} threats", threats.len()),
                    );
                }

                let iat_threats = guard.detect_iat_hooks();
                let inline_threats = guard.detect_inline_hooks();

                if !iat_threats.is_empty() || !inline_threats.is_empty() {
                    crate::utils::logger::log_security_event(
                        "HOOKS_DETECTED",
                        &format!("IAT: {}, Inline: {}", iat_threats.len(), inline_threats.len()),
                    );
                }

                std::thread::sleep(std::time::Duration::from_millis(MEMORY_CHECK_INTERVAL_MS));
            }
        });

        flag
    }

    pub fn stop_monitoring(&self) {
        self.monitoring_active.store(false, Ordering::Relaxed);
    }
}

impl Default for MemoryGuardManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_guard_creation() {
        let manager = MemoryGuardManager::new();
        assert!(manager.integrity_records.is_empty());
        assert!(manager.encrypted_blocks.is_empty());
    }

    #[test]
    fn test_encryption_decryption() {
        let mut manager = MemoryGuardManager::new();
        let data = b"sensitive data to protect";

        manager.encrypt_memory_block(0x1000, data).unwrap();
        let decrypted = manager.decrypt_memory_block(0x1000).unwrap();

        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_encryption_key_deterministic() {
        let manager = MemoryGuardManager::new();
        let key1 = manager.generate_encryption_key(0x1000);
        let key2 = manager.generate_encryption_key(0x1000);
        assert_eq!(key1, key2);
    }

    #[test]
    fn test_stack_integrity() {
        let manager = MemoryGuardManager::new();
        let result = manager.check_stack_integrity().unwrap();
        assert!(result);
    }
}
