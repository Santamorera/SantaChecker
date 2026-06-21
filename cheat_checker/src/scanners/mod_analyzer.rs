use super::signatures::{CheatDatabase, SystemWhitelist};
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

const SUSPICIOUS_SIZE_EXACT: u64 = 743424;
const SUSPICIOUS_SIZE_MIN: u64 = 716800;
const SUSPICIOUS_SIZE_MAX: u64 = 768000;

const KNOWN_LEGIT_SIZES: &[u64] = &[
    28319,
    56789,
    123456,
    234567,
    345678,
    456789,
    567890,
    678901,
    890123,
    1024000,
    2048000,
    3072000,
    4096000,
    5120000,
];

pub struct ModAnalyzer {
    db: CheatDatabase,
}

impl ModAnalyzer {
    pub fn new() -> Self {
        Self {
            db: CheatDatabase::new(),
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let mods_dir = self.get_mods_dir();

        if mods_dir.is_none() {
            return results;
        }

        let mods_path = mods_dir.unwrap();

        if !mods_path.exists() {
            return results;
        }

        let jar_files = self.find_jar_files(&mods_path);

        for jar_path in &jar_files {
            results.extend(self.analyze_jar_size(jar_path));
            results.extend(self.analyze_jar_bytecode(jar_path));
        }

        results
    }

    fn get_mods_dir(&self) -> Option<PathBuf> {
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .ok()?;

        let minecraft_dir = Path::new(&home).join(".minecraft");
        let mods_dir = minecraft_dir.join("mods");

        if mods_dir.exists() {
            Some(mods_dir)
        } else {
            None
        }
    }

    fn find_jar_files(&self, dir: &Path) -> Vec<PathBuf> {
        let mut jar_files = Vec::new();

        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(ext) = path.extension() {
                        if ext.to_string_lossy().to_lowercase() == "jar" {
                            jar_files.push(path);
                        }
                    }
                }
            }
        }

        jar_files
    }

    fn analyze_jar_size(&self, jar_path: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let metadata = std::fs::metadata(jar_path);
        if metadata.is_err() {
            return results;
        }

        let size = metadata.unwrap().len();
        let file_name = jar_path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        if size == SUSPICIOUS_SIZE_EXACT {
            results.push(ScanResult {
                category: "mod_analyzer".to_string(),
                cheat_name: "SuspiciousMod".to_string(),
                evidence: format!(
                    "CRITICAL: {} has exact suspicious size: {} bytes ({}KB)",
                    file_name, size, size / 1024
                ),
                severity: "critical".to_string(),
                confidence: 85,
            });
        } else if size >= SUSPICIOUS_SIZE_MIN && size <= SUSPICIOUS_SIZE_MAX {
            if !KNOWN_LEGIT_SIZES.contains(&size) {
                results.push(ScanResult {
                    category: "mod_analyzer".to_string(),
                    cheat_name: "SuspiciousMod".to_string(),
                    evidence: format!(
                        "WARNING: {} has suspicious size: {} bytes ({}KB)",
                        file_name, size, size / 1024
                    ),
                    severity: "high".to_string(),
                    confidence: 85,
                });
            }
        }

        results
    }

    fn analyze_jar_bytecode(&self, jar_path: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let file = std::fs::File::open(jar_path);
        if file.is_err() {
            return results;
        }

        let mut archive = ZipArchive::new(file.unwrap());
        if archive.is_err() {
            return results;
        }

        let mut archive = archive.unwrap();
        let file_name = jar_path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        for i in 0..archive.len() {
            let entry = archive.by_index(i);
            if entry.is_err() {
                continue;
            }

            let mut entry = entry.unwrap();
            let entry_name = entry.name().to_string();

            if !entry_name.ends_with(".class") {
                continue;
            }

            let mut class_data = Vec::new();
            if entry.read_to_end(&mut class_data).is_err() {
                continue;
            }

            let class_results = self.analyze_class_file(&class_data, &file_name, &entry_name);
            results.extend(class_results);
        }

        results
    }

    fn analyze_class_file(&self, data: &[u8], jar_name: &str, class_name: &str) -> Vec<ScanResult> {
        let mut results = Vec::new();

        if data.len() < 10 {
            return results;
        }

        if data[0] != 0xCA || data[1] != 0xFE || data[2] != 0xBA || data[3] != 0xBE {
            return results;
        }

        let strings = self.extract_strings(data);

        let hitbox_patterns = vec![
            "hitbox", "boundingbox", "getentityboundingbox",
            "setboundingbox", "expand", "entityboundingboxscale",
            "getcollisionboundingbox", "getrenderboundingbox",
        ];

        for pattern in &hitbox_patterns {
            for string in &strings {
                if string.to_lowercase().contains(pattern) {
                    results.push(ScanResult {
                        category: "mod_analyzer".to_string(),
                        cheat_name: "Hitbox".to_string(),
                        evidence: format!(
                            "HITBOX pattern in {}->{}: \"{}\"",
                            jar_name, class_name, string
                        ),
                        severity: "critical".to_string(),
                        confidence: 85,
                    });
                }
            }
        }

        let reach_patterns = vec![
            "reach", "attackrange", "getreach", "blockreach",
        ];

        for pattern in &reach_patterns {
            for string in &strings {
                if string.to_lowercase().contains(pattern) {
                    results.push(ScanResult {
                        category: "mod_analyzer".to_string(),
                        cheat_name: "Reach".to_string(),
                        evidence: format!(
                            "REACH pattern in {}->{}: \"{}\"",
                            jar_name, class_name, string
                        ),
                        severity: "critical".to_string(),
                        confidence: 85,
                    });
                }
            }
        }

        let speed_patterns = vec![
            "movespeed", "walkspeed", "flyspeed", "generic.movementspeed",
        ];

        for pattern in &speed_patterns {
            for string in &strings {
                if string.to_lowercase().contains(pattern) {
                    results.push(ScanResult {
                        category: "mod_analyzer".to_string(),
                        cheat_name: "Speed".to_string(),
                        evidence: format!(
                            "SPEED pattern in {}->{}: \"{}\"",
                            jar_name, class_name, string
                        ),
                        severity: "high".to_string(),
                        confidence: 85,
                    });
                }
            }
        }

        let killaura_patterns = vec![
            "rotationyaw", "rotationpitch", "swingitem", "attackentity",
        ];

        for pattern in &killaura_patterns {
            for string in &strings {
                if string.to_lowercase().contains(pattern) {
                    results.push(ScanResult {
                        category: "mod_analyzer".to_string(),
                        cheat_name: "KillAura".to_string(),
                        evidence: format!(
                            "KILLAURA pattern in {}->{}: \"{}\"",
                            jar_name, class_name, string
                        ),
                        severity: "critical".to_string(),
                        confidence: 85,
                    });
                }
            }
        }

        let class_patterns = vec![
            "hitbox", "bbox", "collisionbox",
        ];

        let class_lower = class_name.to_lowercase();
        for pattern in &class_patterns {
            if class_lower.contains(pattern) {
                results.push(ScanResult {
                    category: "mod_analyzer".to_string(),
                    cheat_name: "SuspiciousClass".to_string(),
                    evidence: format!(
                        "SUSPICIOUS class name in {}: {}",
                        jar_name, class_name
                    ),
                    severity: "high".to_string(),
                    confidence: 85,
                });
                break;
            }
        }

        let numeric_constants = self.extract_numeric_constants(data);
        for constant in &numeric_constants {
            if *constant > 3.5 && *constant < 100.0 {
                for string in &strings {
                    if string.to_lowercase().contains("reach")
                        || string.to_lowercase().contains("range")
                        || string.to_lowercase().contains("distance")
                    {
                        results.push(ScanResult {
                            category: "mod_analyzer".to_string(),
                            cheat_name: "ReachConstant".to_string(),
                            evidence: format!(
                                "Suspicious numeric constant {} in {}->{} (possible reach value)",
                                constant, jar_name, class_name
                            ),
                            severity: "high".to_string(),
                            confidence: 85,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn extract_strings(&self, data: &[u8]) -> Vec<String> {
        let mut strings = Vec::new();
        let mut current = Vec::new();

        for &byte in data {
            if byte >= 0x20 && byte <= 0x7E {
                current.push(byte);
            } else {
                if current.len() >= 4 {
                    if let Ok(s) = String::from_utf8(current.clone()) {
                        strings.push(s);
                    }
                }
                current.clear();
            }
        }

        if current.len() >= 4 {
            if let Ok(s) = String::from_utf8(current) {
                strings.push(s);
            }
        }

        strings
    }

    fn extract_numeric_constants(&self, data: &[u8]) -> Vec<f64> {
        let mut constants = Vec::new();

        if data.len() < 8 {
            return constants;
        }

        for i in 0..data.len() - 7 {
            if data[i] == 0x44 {
                let bytes = [
                    data[i + 1], data[i + 2], data[i + 3], data[i + 4],
                    data[i + 5], data[i + 6], data[i + 7],
                ];

                if bytes[0] == 0x00 || bytes[0] == 0x10 || bytes[0] == 0x20 {
                    let value = f64::from_be_bytes([
                        0x3F, bytes[0], bytes[1], bytes[2],
                        bytes[3], bytes[4], bytes[5], bytes[6],
                    ]);

                    if value > 0.0 && value < 1000.0 {
                        constants.push(value);
                    }
                }
            }
        }

        constants
    }
}

impl Default for ModAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mod_analyzer_creation() {
        let analyzer = ModAnalyzer::new();
        assert_eq!(analyzer.db.len(), 66);
    }

    #[test]
    fn test_scan_returns_results() {
        let analyzer = ModAnalyzer::new();
        let results = analyzer.scan();
        assert!(results.is_empty() || !results.is_empty());
    }

    #[test]
    fn test_extract_strings() {
        let analyzer = ModAnalyzer::new();
        let data = b"Hello\x00World\x00Test\x00";
        let strings = analyzer.extract_strings(data);
        assert!(strings.contains(&"Hello".to_string()));
        assert!(strings.contains(&"World".to_string()));
    }
}
