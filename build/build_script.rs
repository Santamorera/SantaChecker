use std::fs;
use std::path::Path;
use sha2::{Sha256, Digest};

pub struct BuildScript {
    input_path: String,
    output_path: String,
    signing_key: Vec<u8>,
}

impl BuildScript {
    pub fn new(input_path: &str, output_path: &str) -> Self {
        Self {
            input_path: input_path.to_string(),
            output_path: output_path.to_string(),
            signing_key: Self::generate_signing_key(),
        }
    }

    fn generate_signing_key() -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(b"santacore_signing_key");
        hasher.finalize().to_vec()
    }

    pub fn build(&self) -> Result<(), String> {
        println!("[Build] Starting build process...");

        println!("[Build] Computing file hashes...");
        let hashes = self.compute_file_hashes()?;
        println!("[Build] Computed hashes for {} files", hashes.len());

        println!("[Build] Embedding hashes into binary...");
        self.embed_hashes(&hashes)?;

        println!("[Build] Signing binary...");
        self.sign_binary()?;

        println!("[Build] Obfuscating strings...");
        self.obfuscate_strings()?;

        println!("[Build] Build complete!");
        Ok(())
    }

    fn compute_file_hashes(&self) -> Result<Vec<(String, String)>, String> {
        let mut hashes = Vec::new();
        let path = Path::new(&self.input_path);

        if path.is_file() {
            let hash = self.compute_hash(path)?;
            hashes.push((path.to_string_lossy().to_string(), hash));
        } else if path.is_dir() {
            for entry in fs::read_dir(path).map_err(|e| format!("Failed to read dir: {}", e))? {
                let entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
                let path = entry.path();

                if path.is_file() {
                    let hash = self.compute_hash(&path)?;
                    hashes.push((path.to_string_lossy().to_string(), hash));
                }
            }
        }

        Ok(hashes)
    }

    fn compute_hash(&self, path: &Path) -> Result<String, String> {
        let data = fs::read(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        Ok(hex::encode(hasher.finalize()))
    }

    fn embed_hashes(&self, hashes: &[(String, String)]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(hashes)
            .map_err(|e| format!("JSON serialization error: {}", e))?;

        let hash_path = Path::new(&self.output_path).join("hashes.json");
        fs::write(&hash_path, json)
            .map_err(|e| format!("Failed to write hashes: {}", e))?;

        Ok(())
    }

    fn sign_binary(&self) -> Result<(), String> {
        let binary_path = Path::new(&self.output_path).join("SC AntiCheat.exe");

        if binary_path.exists() {
            let data = fs::read(&binary_path)
                .map_err(|e| format!("Failed to read binary: {}", e))?;

            let mut hasher = Sha256::new();
            hasher.update(&data);
            let hash = hasher.finalize();

            let mut signature = hash.to_vec();
            for (i, byte) in signature.iter_mut().enumerate() {
                *byte ^= self.signing_key[i % self.signing_key.len()];
            }

            let sig_path = binary_path.with_extension("exe.sig");
            fs::write(&sig_path, &signature)
                .map_err(|e| format!("Failed to write signature: {}", e))?;
        }

        Ok(())
    }

    fn obfuscate_strings(&self) -> Result<(), String> {
        println!("[Build] String obfuscation placeholder");
        Ok(())
    }
}

pub fn run_build() {
    let script = BuildScript::new(".", "dist");
    match script.build() {
        Ok(()) => println!("[Build] Success!"),
        Err(e) => eprintln!("[Build] Error: {}", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_script_creation() {
        let script = BuildScript::new(".", "dist");
        assert_eq!(script.input_path, ".");
        assert_eq!(script.output_path, "dist");
        assert!(!script.signing_key.is_empty());
    }

    #[test]
    fn test_compute_hash() {
        let script = BuildScript::new(".", "dist");
        let temp_dir = std::path::PathBuf::from("/tmp/santacore_build_test");
        let _ = fs::create_dir_all(&temp_dir);

        let test_file = temp_dir.join("test.txt");
        fs::write(&test_file, b"test content").unwrap();

        let hash = script.compute_hash(&test_file).unwrap();
        assert_eq!(hash.len(), 64);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
