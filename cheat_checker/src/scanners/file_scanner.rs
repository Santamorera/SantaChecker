use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use super::signatures::{CheatDatabase, SystemWhitelist};

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub category: String,
    pub cheat_name: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: u8,
}

pub struct FileScanner {
    db: CheatDatabase,
    scan_dirs: Vec<PathBuf>,
}

impl FileScanner {
    pub fn new() -> Self {
        let db = CheatDatabase::new();
        let scan_dirs = Self::collect_scan_dirs();

        Self { db, scan_dirs }
    }

    fn collect_scan_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        for var in &["APPDATA", "LOCALAPPDATA", "TEMP", "USERPROFILE"] {
            if let Ok(path) = env::var(var) {
                let p = PathBuf::from(path);
                if p.is_dir() {
                    dirs.push(p);
                }
            }
        }

        if let Ok(appdata) = env::var("APPDATA") {
            let mc_path = PathBuf::from(appdata).join(".minecraft");
            if mc_path.is_dir() {
                dirs.push(mc_path);
            }
        }

        if let Ok(profile) = env::var("USERPROFILE") {
            let profile = PathBuf::from(profile);
            for name in &["Downloads", "Desktop", "Documents"] {
                let p = profile.join(name);
                if p.is_dir() {
                    dirs.push(p);
                }
            }
        }

        for drive in &["C:\\", "D:\\", "E:\\"] {
            let p = PathBuf::from(drive);
            if p.is_dir() {
                dirs.push(p);
            }
        }

        if let Ok(win_dir) = env::var("SystemRoot") {
            let recycle = PathBuf::from(win_dir).join("$Recycle.Bin");
            if recycle.is_dir() {
                dirs.push(recycle);
            }
        }

        dirs
    }

    pub fn scan(&self) -> Vec<ScanResult> {
        let mut results = Vec::new();

        for dir in &self.scan_dirs {
            let depth = if dir.to_string_lossy().contains("AppData") {
                4
            } else {
                3
            };

            results.extend(self.scan_directory(dir, depth));
        }

        results
    }

    fn scan_directory(&self, directory: &Path, max_depth: usize) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let walker = WalkDir::new(directory)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !e.file_name().to_string_lossy().starts_with('.')
            });

        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };

            if entry.file_type().is_file() {
                let fname = entry.file_name().to_string_lossy().to_lowercase();
                let fpath = entry.path();
                let fpath_str = fpath.to_string_lossy().to_lowercase();

                if SystemWhitelist::is_whitelisted_file(&fpath_str) {
                    continue;
                }

                for (cheat_name, sigs) in self.db.iter() {
                    for pattern in &sigs.jar_names {
                        if Self::glob_match(&fname, &pattern.to_lowercase()) {
                            let confidence = if fpath_str.contains(".minecraft") && fpath_str.contains("mods") {
                                95
                            } else if fpath_str.contains(".minecraft") {
                                85
                            } else {
                                75
                            };
                            results.push(ScanResult {
                                category: "file".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("JAR file: {}", fpath.display()),
                                severity: "high".to_string(),
                                confidence,
                            });
                            break;
                        }
                    }

                    for pattern in &sigs.file_patterns {
                        let pattern_lower = pattern.to_lowercase();

                        if Self::glob_match(&fpath_str, &pattern_lower) {
                            let confidence = if fpath_str.contains(".minecraft") {
                                70
                            } else {
                                50
                            };
                            results.push(ScanResult {
                                category: "file".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("File match: {}", fpath.display()),
                                severity: "medium".to_string(),
                                confidence,
                            });
                            break;
                        }
                    }
                }
            }

            if entry.file_type().is_dir() {
                let dname = entry.file_name().to_string_lossy().to_lowercase();
                let dpath = entry.path().to_string_lossy().to_lowercase();

                if SystemWhitelist::is_whitelisted_folder(&dpath) {
                    continue;
                }

                for (cheat_name, sigs) in self.db.iter() {
                    for folder in &sigs.folder_names {
                        if folder.to_lowercase() == dname {
                            let confidence = if dpath.contains(".minecraft") {
                                85
                            } else {
                                75
                            };
                            results.push(ScanResult {
                                category: "file".to_string(),
                                cheat_name: cheat_name.to_string(),
                                evidence: format!("Folder: {}", entry.path().display()),
                                severity: "high".to_string(),
                                confidence,
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    pub fn scan_jar(&self, jar_path: &Path) -> Vec<ScanResult> {
        let mut results = Vec::new();

        let file = match fs::File::open(jar_path) {
            Ok(f) => f,
            Err(_) => return results,
        };

        let mut archive = match zip::ZipArchive::new(file) {
            Ok(a) => a,
            Err(_) => return results,
        };

        for i in 0..archive.len() {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let name = entry.name().to_uppercase();
            if name == "META-INF/MANIFEST.MF" {
                let mut content = String::new();
                if entry.read_to_string(&mut content).is_ok() {
                    let content_lower = content.to_lowercase();

                    for (cheat_name, sigs) in self.db.iter() {
                        for pattern in &sigs.process_names {
                            if content_lower.contains(&pattern.to_lowercase()) {
                                results.push(ScanResult {
                                    category: "file".to_string(),
                                    cheat_name: cheat_name.to_string(),
                                    evidence: format!(
                                        "JAR manifest: {} contains {}",
                                        jar_path.display(),
                                        pattern
                                    ),
                                    severity: "high".to_string(),
                                    confidence: 80,
                                });
                                break;
                            }
                        }
                    }
                }
                break;
            }
        }

        results
    }

    fn glob_match(text: &str, pattern: &str) -> bool {
        let pattern = pattern.trim_start_matches("*/");
        let pattern = pattern.trim_start_matches("*/");

        if pattern.contains('*') {
            let parts: Vec<&str> = pattern.split('*').collect();
            if parts.len() == 2 {
                let prefix = parts[0];
                let suffix = parts[1];

                if prefix.is_empty() && suffix.is_empty() {
                    return true;
                }
                if prefix.is_empty() {
                    return text.ends_with(suffix);
                }
                if suffix.is_empty() {
                    return text.starts_with(prefix);
                }
                return text.contains(prefix) && text.contains(suffix);
            }
            return text.contains(&pattern.replace('*', ""));
        }

        text == pattern
    }
}

impl Default for FileScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_match_exact() {
        assert!(FileScanner::glob_match("test.txt", "test.txt"));
        assert!(!FileScanner::glob_match("test.txt", "other.txt"));
    }

    #[test]
    fn test_glob_match_wildcard() {
        assert!(FileScanner::glob_match("impact.jar", "impact*.jar"));
        assert!(FileScanner::glob_match("wurst_client.jar", "wurst*.jar"));
        assert!(!FileScanner::glob_match("clean_mod.jar", "impact*.jar"));
    }

    #[test]
    fn test_glob_match_double_wildcard() {
        assert!(FileScanner::glob_match("something/impact/client", "*/Impact*"));
        assert!(FileScanner::glob_match("other/path", "*/Impact*"));
    }

    #[test]
    fn test_scan_dirs_not_empty() {
        let dirs = FileScanner::collect_scan_dirs();
        assert!(!dirs.is_empty());
    }

    #[test]
    fn test_file_scanner_creation() {
        let scanner = FileScanner::new();
        assert!(!scanner.scan_dirs.is_empty());
    }
}
