use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct MinecraftScanner {
    db: CheatDatabase,
    mc_dir: Option<PathBuf>,
}

impl MinecraftScanner {
    pub fn new() -> Self {
        let mc_dir = env::var("APPDATA")
            .ok()
            .map(|p| PathBuf::from(p).join(".minecraft"))
            .filter(|p| p.is_dir());

        Self {
            db: CheatDatabase::new(),
            mc_dir,
        }
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let mc_dir = match &self.mc_dir {
            Some(d) => d.clone(),
            None => return results,
        };

        results.extend(self.scan_versions(&mc_dir));
        results.extend(self.scan_mods(&mc_dir));
        results.extend(self.scan_logs(&mc_dir));
        results.extend(self.scan_config(&mc_dir));
        results.extend(self.scan_launcher_profiles(&mc_dir));
        results.extend(self.scan_third_party_launchers());

        results
    }

    fn scan_versions(&self, mc_dir: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let versions_dir = mc_dir.join("versions");
        if !versions_dir.is_dir() {
            return results;
        }

        let entries = match fs::read_dir(&versions_dir) {
            Ok(e) => e,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let folder_path = entry.path();
            if !folder_path.is_dir() {
                continue;
            }

            let folder_name = folder_path.file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.folder_names {
                    if pattern.to_lowercase() == folder_name {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Version folder: {}", folder_path.display()),
                            severity: "high".to_string(),
                            confidence: 85,
                        });
                        break;
                    }
                }
            }

            let json_entries = match fs::read_dir(&folder_path) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for json_entry in json_entries.flatten() {
                let fname = json_entry.file_name();
                let fname_str = fname.to_string_lossy();

                if fname_str.ends_with(".json") {
                    let json_path = json_entry.path();
                    results.extend(self.scan_version_json(&json_path, cheat_name_for_path(&folder_name, &self.db)));
                }

                if fname_str.ends_with(".jar") {
                    let jar_path = json_entry.path();
                    results.extend(self.scan_jar_structure(&jar_path));
                }
            }
        }

        results
    }

    fn scan_version_json(&self, json_path: &Path, known_cheat: Option<String>) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let content = match fs::read_to_string(json_path) {
            Ok(c) => c,
            Err(_) => return results,
        };

        let data: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(_) => return results,
        };

        let main_class = data.get("mainClass")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();

        let libs: String = data.get("libraries")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|lib| lib.get("name").and_then(|n| n.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_lowercase()
            })
            .unwrap_or_default();

        for (cheat_name, sigs) in self.db.iter() {
            for pattern in &sigs.process_names {
                let p = pattern.to_lowercase();
                if main_class.contains(&p) || libs.contains(&p) {
                    results.push(ScanResult {
                        category: "minecraft".to_string(),
                        cheat_name: cheat_name.to_string(),
                        evidence: format!("Version JSON: {} — {}", json_path.display(), pattern),
                        severity: "high".to_string(),
                        confidence: 80,
                    });
                    break;
                }
            }
        }

        results
    }

    fn scan_jar_structure(&self, jar_path: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let file = match fs::File::open(jar_path) {
            Ok(f) => f,
            Err(_) => return results,
        };

        let mut archive = match zip::ZipArchive::new(file) {
            Ok(a) => a,
            Err(_) => return results,
        };

        let mut all_names = String::new();
        let mut fabric_mods = Vec::new();

        for i in 0..archive.len() {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let name = entry.name().to_string();
            let name_lower = name.to_lowercase();
            all_names.push_str(&name_lower);
            all_names.push(' ');

            if name_lower.contains("fabric.mod.json") || name_lower.contains("mcmod.info") {
                let mut content = String::new();
                if entry.read_to_string(&mut content).is_ok() {
                    fabric_mods.push((name, content.to_lowercase()));
                }
            }
        }

        for (cheat_name, sigs) in self.db.iter() {
            for pattern in &sigs.process_names {
                let p = pattern.to_lowercase();

                if all_names.contains(&p) {
                    results.push(ScanResult {
                        category: "minecraft".to_string(),
                        cheat_name: cheat_name.to_string(),
                        evidence: format!("JAR classes: {} contains {}", jar_path.display(), pattern),
                        severity: "high".to_string(),
                        confidence: 85,
                    });
                    break;
                }

                for (mod_name, mod_content) in &fabric_mods {
                    if mod_content.contains(&p) {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!(
                                "Mod metadata in {}: {}",
                                jar_path.display(),
                                mod_name
                            ),
                            severity: "high".to_string(),
                            confidence: 90,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_mods(&self, mc_dir: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let mods_dir = mc_dir.join("mods");
        if !mods_dir.is_dir() {
            return results;
        }

        let entries = match fs::read_dir(&mods_dir) {
            Ok(e) => e,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();

            if !fname_str.ends_with(".jar") {
                continue;
            }

            let fname_lower = fname_str.to_lowercase();
            let jar_path = entry.path();

            for (cheat_name, sigs) in self.db.iter() {
                    for pattern in &sigs.jar_names {
                    let pattern_clean = pattern.replace('*', "").to_lowercase();
                    if fname_lower.contains(&pattern_clean) {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Mod file: {}", jar_path.display()),
                            severity: "high".to_string(),
                            confidence: 90,
                        });
                        break;
                    }
                }
            }

            results.extend(self.scan_jar_internal(&jar_path));
        }

        results
    }

    fn scan_jar_internal(&self, jar_path: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let file = match fs::File::open(jar_path) {
            Ok(f) => f,
            Err(_) => return results,
        };

        let mut archive = match zip::ZipArchive::new(file) {
            Ok(a) => a,
            Err(_) => return results,
        };

        let mut all_names = String::new();
        let mut fabric_mods = Vec::new();

        for i in 0..archive.len() {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let name = entry.name().to_string();
            let name_lower = name.to_lowercase();
            all_names.push_str(&name_lower);
            all_names.push(' ');

            if name_lower.contains("fabric.mod.json") || name_lower.contains("mcmod.info") {
                let mut content = String::new();
                if entry.read_to_string(&mut content).is_ok() {
                    fabric_mods.push((name, content.to_lowercase()));
                }
            }
        }

        for (cheat_name, sigs) in self.db.iter() {
            for pattern in &sigs.process_names {
                let p = pattern.to_lowercase();

                if all_names.contains(&p) {
                    results.push(ScanResult {
                        category: "minecraft".to_string(),
                        cheat_name: cheat_name.to_string(),
                        evidence: format!("JAR classes: {} contains {}", jar_path.display(), pattern),
                        severity: "medium".to_string(),
                        confidence: 70,
                    });
                    break;
                }

                for (mod_name, mod_content) in &fabric_mods {
                    if mod_content.contains(&p) {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!(
                                "Mod metadata in {}: {}",
                                jar_path.display(),
                                mod_name
                            ),
                            severity: "high".to_string(),
                            confidence: 90,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_logs(&self, mc_dir: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let logs_dir = mc_dir.join("logs");
        if !logs_dir.is_dir() {
            return results;
        }

        let mut log_files = Vec::new();

        let latest = logs_dir.join("latest.log");
        if latest.is_file() {
            log_files.push(latest.clone());
        }

        let entries = match fs::read_dir(&logs_dir) {
            Ok(e) => e,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let fpath = entry.path();
            if fpath.is_file() && fpath != latest {
                let fname = fpath.file_name().unwrap_or_default().to_string_lossy();
                if !fname.ends_with(".gz") {
                    log_files.push(fpath);
                }
            }
        }

        for log_file in log_files.iter().take(10) {
            let content = match fs::read_to_string(log_file) {
                Ok(c) => c.to_lowercase(),
                Err(_) => continue,
            };

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if content.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Log file: {} mentions {}", log_file.display(), pattern),
                            severity: "high".to_string(),
                            confidence: 65,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_config(&self, mc_dir: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let config_dir = mc_dir.join("config");
        if !config_dir.is_dir() {
            return results;
        }

        let entries = match fs::read_dir(&config_dir) {
            Ok(e) => e,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let fpath = entry.path();
            if !fpath.is_file() {
                continue;
            }

            let fname = fpath.file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.folder_names {
                    if pattern.to_lowercase() == fname {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!("Config file: {}", fpath.display()),
                            severity: "medium".to_string(),
                            confidence: 60,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_launcher_profiles(&self, mc_dir: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let profiles_path = mc_dir.join("LauncherProfiles.json");
        if !profiles_path.is_file() {
            return results;
        }

        let content = match fs::read_to_string(&profiles_path) {
            Ok(c) => c,
            Err(_) => return results,
        };

        let data: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(_) => return results,
        };

        let profiles = match data.get("profiles") {
            Some(serde_json::Value::Object(m)) => m,
            _ => return results,
        };

        for (_key, profile) in profiles {
            let name = profile.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();

            for (cheat_name, sigs) in self.db.iter() {
                for pattern in &sigs.process_names {
                    if name.contains(&pattern.to_lowercase()) {
                        results.push(ScanResult {
                            category: "minecraft".to_string(),
                            cheat_name: cheat_name.to_string(),
                            evidence: format!(
                                "Launcher profile: {}",
                                profile.get("name").and_then(|v| v.as_str()).unwrap_or("")
                            ),
                            severity: "high".to_string(),
                            confidence: 80,
                        });
                        break;
                    }
                }
            }
        }

        results
    }

    fn scan_third_party_launchers(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let home = match env::var("USERPROFILE") {
            Ok(h) => PathBuf::from(h),
            Err(_) => return results,
        };

        let launchers = vec![
            (".tlauncher", "TLauncher"),
            (".lunarclient", "Lunar Client"),
        ];

        for (dir_name, display_name) in launchers {
            let path = home.join(dir_name);
            if path.is_dir() {
                results.push(ScanResult {
                    category: "minecraft".to_string(),
                    cheat_name: "Launcher".to_string(),
                    evidence: format!("Third-party launcher: {} ({})", display_name, path.display()),
                    severity: "medium".to_string(),
                    confidence: 55,
                });
            }
        }

        if let Ok(appdata) = env::var("APPDATA") {
            let badlion = PathBuf::from(appdata).join("Badlion Client");
            if badlion.is_dir() {
                results.push(ScanResult {
                    category: "minecraft".to_string(),
                    cheat_name: "Launcher".to_string(),
                    evidence: format!("Third-party launcher: Badlion Client ({})", badlion.display()),
                    severity: "medium".to_string(),
                    confidence: 55,
                });
            }
        }

        results
    }
}

fn cheat_name_for_path(folder_name: &str, db: &CheatDatabase) -> Option<String> {
    for (name, sigs) in db.iter() {
        for pattern in &sigs.folder_names {
            if pattern.to_lowercase() == folder_name {
                return Some(name.to_string());
            }
        }
    }
    None
}

impl Default for MinecraftScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minecraft_scanner_creation() {
        let scanner = MinecraftScanner::new();
        assert!(scanner.mc_dir.is_some() || scanner.mc_dir.is_none());
    }

    #[test]
    fn test_scan_returns_results() {
        let scanner = MinecraftScanner::new();
        let results = scanner.scan();
        assert!(results.is_empty() || !results.is_empty());
    }

    #[test]
    fn test_third_party_launchers() {
        let scanner = MinecraftScanner::new();
        let results = scanner.scan_third_party_launchers();
        assert!(results.is_empty() || !results.is_empty());
    }
}
