use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct RegistryScanner {
    db: CheatDatabase,
}

impl RegistryScanner {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        results.extend(self.scan_software());
        results.extend(self.scan_autorun());
        results.extend(self.scan_userassist());
        results.extend(self.scan_uninstall());
        results.extend(self.scan_bam());
        results.extend(self.scan_muicache());

        results
    }

    fn scan_software(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{
                RegOpenKeyExA, RegEnumKeyA, RegCloseKey,
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            };
            use winapi::um::winnt::KEY_READ;

            for root in &[HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
                unsafe {
                    let mut hkey = std::ptr::null_mut();
                    let subkey = std::ffi::CString::new("Software").unwrap();

                    if RegOpenKeyExA(
                        *root,
                        subkey.as_ptr(),
                        0,
                        KEY_READ,
                        &mut hkey,
                    ) != 0 {
                        continue;
                    }

                    let mut index = 0;
                    let mut key_name = [0u8; 256];

                    loop {
                        let result = RegEnumKeyA(
                            hkey,
                            index,
                            key_name.as_mut_ptr() as *mut i8,
                            256,
                        );

                        if result != 0 {
                            break;
                        }

                        let name = String::from_utf8_lossy(&key_name)
                            .trim_end_matches('\0')
                            .to_string();

                        let name_lower = name.to_lowercase();

                        for (cheat_name, sigs) in self.db.iter() {
                            for pattern in &sigs.registry_keys {
                                let pattern_base = pattern.split('\\').last()
                                    .unwrap_or("")
                                    .to_lowercase();

                                if name_lower.contains(&pattern_base) {
                                    results.push(ScanResult {
                                        category: "registry".to_string(),
                                        cheat_name: cheat_name.to_string(),
                                        evidence: format!("Registry key: {}", name),
                                        severity: "high".to_string(),
                                        confidence: 65,
                                    });
                                    break;
                                }
                            }
                        }

                        key_name = [0u8; 256];
                        index += 1;
                    }

                    RegCloseKey(hkey);
                }
            }
        }

        results
    }

    fn scan_autorun(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{
                RegOpenKeyExA, RegEnumValueA, RegCloseKey,
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            };
            use winapi::um::winnt::KEY_READ;

            let autorun_path = std::ffi::CString::new(
                r"Software\Microsoft\Windows\CurrentVersion\Run"
            ).unwrap();

            for root in &[HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
                unsafe {
                    let mut hkey = std::ptr::null_mut();

                    if RegOpenKeyExA(
                        *root,
                        autorun_path.as_ptr(),
                        0,
                        KEY_READ,
                        &mut hkey,
                    ) != 0 {
                        continue;
                    }

                    let mut index = 0;
                    let mut value_name = [0u8; 1024];
                    let mut value_data = [0u8; 4096];
                    let mut name_size = 1024u32;
                    let mut data_size = 4096u32;
                    let mut data_type = 0u32;

                    loop {
                        let result = RegEnumValueA(
                            hkey,
                            index,
                            value_name.as_mut_ptr() as *mut i8,
                            &mut name_size,
                            std::ptr::null_mut(),
                            &mut data_type,
                            value_data.as_mut_ptr(),
                            &mut data_size,
                        );

                        if result != 0 {
                            break;
                        }

                        let name = String::from_utf8_lossy(&value_name[..name_size as usize])
                            .to_string();

                        let data = String::from_utf8_lossy(&value_data[..data_size as usize])
                            .to_lowercase();

                        for (cheat_name, sigs) in self.db.iter() {
                            for pattern in &sigs.process_names {
                                if data.contains(&pattern.to_lowercase()) {
                                    results.push(ScanResult {
                                        category: "registry".to_string(),
                                        cheat_name: cheat_name.to_string(),
                                        evidence: format!("Autorun: {} = {}", name, data),
                                        severity: "high".to_string(),
                                        confidence: 75,
                                    });
                                    break;
                                }
                            }
                        }

                        value_name = [0u8; 1024];
                        value_data = [0u8; 4096];
                        name_size = 1024;
                        data_size = 4096;
                        index += 1;
                    }

                    RegCloseKey(hkey);
                }
            }
        }

        results
    }

    fn scan_userassist(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{
                RegOpenKeyExA, RegEnumKeyA, RegEnumValueA, RegCloseKey,
                HKEY_CURRENT_USER,
            };
            use winapi::um::winnt::KEY_READ;

            let userassist_path = std::ffi::CString::new(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
            ).unwrap();

            unsafe {
                let mut hkey = std::ptr::null_mut();

                if RegOpenKeyExA(
                    HKEY_CURRENT_USER,
                    userassist_path.as_ptr(),
                    0,
                    KEY_READ,
                    &mut hkey,
                ) != 0 {
                    return results;
                }

                let mut index = 0;
                let mut subkey_name = [0u8; 256];

                loop {
                    let result = RegEnumKeyA(
                        hkey,
                        index,
                        subkey_name.as_mut_ptr() as *mut i8,
                        256,
                    );

                    if result != 0 {
                        break;
                    }

                    let subkey_full = format!(
                        "{}\\{}",
                        userassist_path.to_str().unwrap_or(""),
                        String::from_utf8_lossy(&subkey_name)
                            .trim_end_matches('\0')
                    );
                    let subkey_cstr = std::ffi::CString::new(subkey_full).unwrap();

                    let mut subkey = std::ptr::null_mut();
                    if RegOpenKeyExA(
                        HKEY_CURRENT_USER,
                        subkey_cstr.as_ptr(),
                        0,
                        KEY_READ,
                        &mut subkey,
                    ) == 0 {
                        let mut j = 0;
                        let mut value_name = [0u8; 1024];
                        let mut value_data = [0u8; 4096];
                        let mut name_size = 1024u32;
                        let mut data_size = 4096u32;
                        let mut data_type = 0u32;

                        loop {
                            let result = RegEnumValueA(
                                subkey,
                                j,
                                value_name.as_mut_ptr() as *mut i8,
                                &mut name_size,
                                std::ptr::null_mut(),
                                &mut data_type,
                                value_data.as_mut_ptr(),
                                &mut data_size,
                            );

                            if result != 0 {
                                break;
                            }

                            let encoded_name = String::from_utf8_lossy(&value_name[..name_size as usize]);
                            let decoded = rot13_decode(&encoded_name);

                            if !decoded.is_empty() {
                                let decoded_lower = decoded.to_lowercase();

                                for (cheat_name, sigs) in self.db.iter() {
                                    for pattern in &sigs.process_names {
                                        if decoded_lower.contains(&pattern.to_lowercase()) {
                                            results.push(ScanResult {
                                                category: "registry".to_string(),
                                                cheat_name: cheat_name.to_string(),
                                                evidence: format!("UserAssist (ROT13): {}", decoded),
                                                severity: "high".to_string(),
                                                confidence: 70,
                                            });
                                            break;
                                        }
                                    }
                                }
                            }

                            value_name = [0u8; 1024];
                            value_data = [0u8; 4096];
                            name_size = 1024;
                            data_size = 4096;
                            j += 1;
                        }

                        RegCloseKey(subkey);
                    }

                    subkey_name = [0u8; 256];
                    index += 1;
                }

                RegCloseKey(hkey);
            }
        }

        results
    }

    fn scan_uninstall(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{
                RegOpenKeyExA, RegEnumKeyA, RegQueryValueExA, RegCloseKey,
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            };
            use winapi::um::winnt::KEY_READ;

            let uninstall_path = std::ffi::CString::new(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
            ).unwrap();

            for root in &[HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
                unsafe {
                    let mut hkey = std::ptr::null_mut();

                    if RegOpenKeyExA(
                        *root,
                        uninstall_path.as_ptr(),
                        0,
                        KEY_READ,
                        &mut hkey,
                    ) != 0 {
                        continue;
                    }

                    let mut index = 0;
                    let mut subkey_name = [0u8; 256];

                    loop {
                        let result = RegEnumKeyA(
                            hkey,
                            index,
                            subkey_name.as_mut_ptr() as *mut i8,
                            256,
                        );

                        if result != 0 {
                            break;
                        }

                        let subkey_full = format!(
                            "{}\\{}",
                            uninstall_path.to_str().unwrap_or(""),
                            String::from_utf8_lossy(&subkey_name)
                                .trim_end_matches('\0')
                        );
                        let subkey_cstr = std::ffi::CString::new(subkey_full).unwrap();

                        let mut subkey = std::ptr::null_mut();
                        if RegOpenKeyExA(
                            *root,
                            subkey_cstr.as_ptr(),
                            0,
                            KEY_READ,
                            &mut subkey,
                        ) == 0 {
                            let mut display_name = [0u8; 1024];
                            let mut name_size = 1024u32;
                            let mut data_type = 0u32;

                            let value_name = std::ffi::CString::new("DisplayName").unwrap();

                            if RegQueryValueExA(
                                subkey,
                                value_name.as_ptr(),
                                std::ptr::null_mut(),
                                &mut data_type,
                                display_name.as_mut_ptr(),
                                &mut name_size,
                            ) == 0 {
                                let name_str = String::from_utf8_lossy(&display_name[..name_size as usize])
                                    .to_lowercase();

                                for (cheat_name, sigs) in self.db.iter() {
                                    for pattern in &sigs.process_names {
                                        if name_str.contains(&pattern.to_lowercase()) {
                                            let original = String::from_utf8_lossy(&display_name[..name_size as usize]);
                                            results.push(ScanResult {
                                                category: "registry".to_string(),
                                                cheat_name: cheat_name.to_string(),
                                                evidence: format!("Installed program: {}", original),
                                                severity: "high".to_string(),
                                                confidence: 55,
                                            });
                                            break;
                                        }
                                    }
                                }
                            }

                            RegCloseKey(subkey);
                        }

                        subkey_name = [0u8; 256];
                        index += 1;
                    }

                    RegCloseKey(hkey);
                }
            }
        }

        results
    }

    fn scan_bam(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let output = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
                "/s",
            ])
            .output();

        if let Ok(out) = output {
            let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if stdout.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "registry".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("BAM entry found: {}", pattern),
                            severity: "high".to_string(),
                            confidence: 60,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_muicache(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        #[cfg(target_os = "windows")]
        {
            use winapi::um::winreg::{
                RegOpenKeyExA, RegEnumValueA, RegCloseKey,
                HKEY_CURRENT_USER,
            };
            use winapi::um::winnt::KEY_READ;

            let paths = vec![
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                r"Software\Microsoft\Windows\ShellNoRoam\MUICache",
            ];

            for path in paths {
                let cpath = std::ffi::CString::new(path).unwrap();

                unsafe {
                    let mut hkey = std::ptr::null_mut();

                    if RegOpenKeyExA(
                        HKEY_CURRENT_USER,
                        cpath.as_ptr(),
                        0,
                        KEY_READ,
                        &mut hkey,
                    ) != 0 {
                        continue;
                    }

                    let mut index = 0;
                    let mut value_name = [0u8; 1024];
                    let mut value_data = [0u8; 4096];
                    let mut name_size = 1024u32;
                    let mut data_size = 4096u32;
                    let mut data_type = 0u32;

                    loop {
                        let result = RegEnumValueA(
                            hkey,
                            index,
                            value_name.as_mut_ptr() as *mut i8,
                            &mut name_size,
                            std::ptr::null_mut(),
                            &mut data_type,
                            value_data.as_mut_ptr(),
                            &mut data_size,
                        );

                        if result != 0 {
                            break;
                        }

                        let name = String::from_utf8_lossy(&value_name[..name_size as usize])
                            .to_lowercase();

                        let data = String::from_utf8_lossy(&value_data[..data_size as usize])
                            .to_lowercase();

                        for (cheat_name, sigs) in self.db.iter() {
                            for pattern in &sigs.process_names {
                                let p = pattern.to_lowercase();
                                if name.contains(&p) || data.contains(&p) {
                                    let original_name = String::from_utf8_lossy(&value_name[..name_size as usize]);
                                    let original_data = String::from_utf8_lossy(&value_data[..data_size as usize]);
                                    results.push(ScanResult {
                                        category: "registry".to_string(),
                                        cheat_name: cheat_name.to_string(),
                                        evidence: format!("MUI Cache: {} = {}", original_name, original_data),
                                        severity: "medium".to_string(),
                                        confidence: 45,
                                    });
                                    break;
                                }
                            }
                        }

                        value_name = [0u8; 1024];
                        value_data = [0u8; 4096];
                        name_size = 1024;
                        data_size = 4096;
                        index += 1;
                    }

                    RegCloseKey(hkey);
                }
            }
        }

        results
    }
}

fn rot13_decode(text: &str) -> String {
    let mut result = Vec::new();
    let bytes: Vec<u8> = text.encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();

    let decoded = String::from_utf16_lossy(
        &bytes.chunks(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect::<Vec<_>>()
    );

    for c in decoded.chars() {
        if c >= 'A' && c <= 'Z' {
            result.push(((c as u8 - b'A' + 13) % 26 + b'A') as char);
        } else if c >= 'a' && c <= 'z' {
            result.push(((c as u8 - b'a' + 13) % 26 + b'a') as char);
        } else {
            result.push(c);
        }
    }

    result.into_iter().collect()
}

impl Default for RegistryScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rot13() {
        assert_eq!(rot13_decode("uryyb"), "hello");
        assert_eq!(rot13_decode("Uryyb"), "Hello");
        assert_eq!(rot13_decode("hello"), "uryyb");
    }

    #[test]
    fn test_registry_scanner_creation() {
        let scanner = RegistryScanner::new();
        assert_eq!(scanner.db.len(), 65);
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = RegistryScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }
}
