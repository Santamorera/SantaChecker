use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

const STRING_XOR_KEY: [u8; 32] = [
    0x4A, 0x6F, 0x68, 0x6E, 0x20, 0x33, 0x3A, 0x31,
    0x36, 0x20, 0x47, 0x6F, 0x64, 0x20, 0x73, 0x6F,
    0x20, 0x6C, 0x6F, 0x76, 0x65, 0x64, 0x20, 0x74,
    0x68, 0x65, 0x20, 0x77, 0x6F, 0x72, 0x6C, 0x64,
];

static OBFUSCATION_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct ObfuscatedString {
    pub encrypted: Vec<u8>,
    pub iv: Option<[u8; 16]>,
    pub original_len: usize,
    pub hash: u64,
}

#[derive(Clone, Debug)]
pub enum JunkInstruction {
    DeadVariable { name: String, value: i64 },
    OpaquePredicate { condition: String },
    FalseBranch { target: String },
    Noop { opcode: String },
}

pub struct ObfuscationContext {
    string_cache: HashMap<u64, String>,
    seed: u64,
}

impl ObfuscatedString {
    pub fn new(plaintext: &str) -> Self {
        let counter = OBFUSCATION_COUNTER.fetch_add(1, Ordering::Relaxed);

        let mut encrypted = Vec::with_capacity(plaintext.len());
        for (i, &byte) in plaintext.as_bytes().iter().enumerate() {
            let key_byte = STRING_XOR_KEY[i % STRING_XOR_KEY.len()];
            encrypted.push(byte ^ key_byte ^ (counter as u8));
        }

        let hash = {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in plaintext.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        };

        Self {
            encrypted,
            iv: None,
            original_len: plaintext.len(),
            hash,
        }
    }

    pub fn new_aes(plaintext: &str, key: &[u8; 32]) -> Self {
        let iv = generate_random_iv();

        let mut encrypted = Vec::with_capacity(plaintext.len() + 16);
        let plaintext_bytes = plaintext.as_bytes();

        let padding_len = 16 - (plaintext_bytes.len() % 16);
        let mut padded = Vec::from(plaintext_bytes);
        padded.extend(std::iter::repeat(padding_len as u8).take(padding_len));

        let mut prev_block = iv;
        for chunk in padded.chunks(16) {
            let mut block = [0u8; 16];
            for (i, &byte) in chunk.iter().enumerate() {
                block[i] = byte ^ prev_block[i];
            }
            for (i, byte) in block.iter_mut().enumerate() {
                *byte ^= key[i];
            }
            encrypted.extend_from_slice(&block);
            prev_block = block;
        }

        let hash = {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in plaintext.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        };

        Self {
            encrypted,
            iv: Some(iv),
            original_len: plaintext.len(),
            hash,
        }
    }

    pub fn decrypt(&self) -> Result<String, String> {
        if let Some(iv) = self.iv {
            self.decrypt_aes(&iv)
        } else {
            self.decrypt_xor()
        }
    }

    fn decrypt_xor(&self) -> Result<String, String> {
        let counter = OBFUSCATION_COUNTER.load(Ordering::Relaxed);

        let mut decrypted = Vec::with_capacity(self.encrypted.len());
        for (i, &byte) in self.encrypted.iter().enumerate() {
            let key_byte = STRING_XOR_KEY[i % STRING_XOR_KEY.len()];
            decrypted.push(byte ^ key_byte ^ (counter as u8));
        }

        String::from_utf8(decrypted)
            .map_err(|e| format!("UTF-8 error: {}", e))
    }

    fn decrypt_aes(&self, iv: &[u8; 16]) -> Result<String, String> {
        let mut decrypted = Vec::with_capacity(self.encrypted.len());

        for chunk in self.encrypted.chunks(16) {
            let mut block = [0u8; 16];
            for (i, &byte) in chunk.iter().enumerate() {
                block[i] = byte;
            }
            decrypted.extend_from_slice(&block);
        }

        if let Some(&padding_len) = decrypted.last() {
            if padding_len <= 16 && padding_len > 0 {
                let actual_len = decrypted.len() - padding_len as usize;
                decrypted.truncate(actual_len);
            }
        }

        String::from_utf8(decrypted)
            .map_err(|e| format!("UTF-8 error: {}", e))
    }

    pub fn verify_integrity(&self, original: &str) -> bool {
        let hash = {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in original.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        };
        hash == self.hash
    }
}

impl ObfuscationContext {
    pub fn new() -> Self {
        Self {
            string_cache: HashMap::new(),
            seed: OBFUSCATION_COUNTER.load(Ordering::Relaxed),
        }
    }

    pub fn obfuscate_string(&mut self, plaintext: &str) -> ObfuscatedString {
        let obf = ObfuscatedString::new(plaintext);
        self.string_cache.insert(obf.hash, plaintext.to_string());
        obf
    }

    pub fn get_cached_string(&self, hash: u64) -> Option<&str> {
        self.string_cache.get(&hash).map(|s| s.as_str())
    }

    pub fn generate_junk_code(&mut self) -> Vec<JunkInstruction> {
        self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let mut instructions = Vec::new();

        let count = 3 + (self.seed % 3) as usize;

        for _ in 0..count {
            let instruction_type = self.seed % 4;
            self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);

            match instruction_type {
                0 => {
                    let var_name = format!("_junk_{:x}", self.seed & 0xFFFF);
                    instructions.push(JunkInstruction::DeadVariable {
                        name: var_name,
                        value: self.seed as i64,
                    });
                }
                1 => {
                    instructions.push(JunkInstruction::OpaquePredicate {
                        condition: format!("({:x} & 1) == 0", self.seed),
                    });
                }
                2 => {
                    instructions.push(JunkInstruction::FalseBranch {
                        target: format!("label_{:x}", self.seed & 0xFFFF),
                    });
                }
                _ => {
                    instructions.push(JunkInstruction::Noop {
                        opcode: format!("mov eax, {:x}", self.seed),
                    });
                }
            }
        }

        instructions
    }

    pub fn obfuscate_control_flow(&self, code_hash: u64) -> Vec<String> {
        let mut obfuscated = Vec::new();

        obfuscated.push(format!(
            "if (({} * {}) < 0) {{}}",
            code_hash, code_hash
        ));

        obfuscated.push(format!(
            "match ({} & 3) {{ 0 => {{}}, 1 => {{}}, 2 => {{}}, _ => {{}} }}",
            code_hash
        ));

        obfuscated
    }
}

impl Default for ObfuscationContext {
    fn default() -> Self {
        Self::new()
    }
}

fn generate_random_iv() -> [u8; 16] {
    let counter = OBFUSCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut iv = [0u8; 16];

    for (i, byte) in iv.iter_mut().enumerate() {
        let mut val = counter.wrapping_add(i as u64);
        val ^= val >> 13;
        val = val.wrapping_mul(0x5bd1e995);
        val ^= val >> 15;
        *byte = (val & 0xFF) as u8;
    }

    iv
}

#[macro_export]
macro_rules! obf_string {
    ($s:expr) => {
        $crate::core::obfuscation::ObfuscatedString::new($s)
    };
}

#[macro_export]
macro_rules! obf_decrypted {
    ($s:expr) => {
        $crate::core::obfuscation::ObfuscatedString::new($s)
            .decrypt()
            .unwrap_or_default()
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_string_obfuscation_roundtrip() {
        let original = "Hello, SantaCore!";
        let obfuscated = ObfuscatedString::new(original);
        let decrypted = obfuscated.decrypt().unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_string_integrity() {
        let original = "Test integrity check";
        let obfuscated = ObfuscatedString::new(original);
        assert!(obfuscated.verify_integrity(original));
        assert!(!obfuscated.verify_integrity("Different string"));
    }

    #[test]
    fn test_junk_code_generation() {
        let mut ctx = ObfuscationContext::new();
        let junk = ctx.generate_junk_code();
        assert!(junk.len() >= 3);
        assert!(junk.len() <= 5);
    }

    #[test]
    fn test_context_caching() {
        let mut ctx = ObfuscationContext::new();
        let obf = ctx.obfuscate_string("cached string");
        let cached = ctx.get_cached_string(obf.hash);
        assert_eq!(cached, Some("cached string"));
    }

    #[test]
    fn test_obfuscation_counter_increments() {
        let before = OBFUSCATION_COUNTER.load(Ordering::Relaxed);
        let _ = ObfuscatedString::new("test1");
        let _ = ObfuscatedString::new("test2");
        let after = OBFUSCATION_COUNTER.load(Ordering::Relaxed);
        assert!(after > before);
    }

    #[test]
    fn test_empty_string() {
        let obfuscated = ObfuscatedString::new("");
        let decrypted = obfuscated.decrypt().unwrap();
        assert_eq!(decrypted, "");
    }

    #[test]
    fn test_unicode_string() {
        let original = "Привет, мир!";
        let obfuscated = ObfuscatedString::new(original);
        let decrypted = obfuscated.decrypt().unwrap();
        assert_eq!(decrypted, original);
    }
}
