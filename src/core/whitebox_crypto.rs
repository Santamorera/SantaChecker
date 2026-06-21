use std::collections::HashMap;

pub struct WhiteBoxCrypto {
    substitution_tables: Vec<Vec<u8>>,
    key_schedule: Vec<Vec<u8>>,
    initialized: bool,
}

impl WhiteBoxCrypto {
    pub fn new() -> Self {
        let mut crypto = Self {
            substitution_tables: Vec::new(),
            key_schedule: Vec::new(),
            initialized: false,
        };
        crypto.initialize_tables();
        crypto
    }

    fn initialize_tables(&mut self) {
        for i in 0..16 {
            let mut table = Vec::with_capacity(256);
            for j in 0..256 {
                let mut val = (j as u8).wrapping_add(i as u8);
                val = val.rotate_left(3);
                val ^= 0x5A;
                val = val.wrapping_mul(0x37);
                table.push(val);
            }
            self.substitution_tables.push(table);
        }

        for _ in 0..11 {
            let mut schedule = Vec::with_capacity(16);
            for j in 0..16 {
                schedule.push((j as u8).wrapping_mul(0x9E).wrapping_add(0x37));
            }
            self.key_schedule.push(schedule);
        }

        self.initialized = true;
    }

    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        if !self.initialized {
            return data.to_vec();
        }

        let mut result = data.to_vec();

        for round in 0..self.key_schedule.len().min(result.len()) {
            for (i, byte) in result.iter_mut().enumerate() {
                let table_idx = (round + i) % self.substitution_tables.len();
                *byte = self.substitution_tables[table_idx][*byte as usize];
                *byte ^= self.key_schedule[round][i % self.key_schedule[round].len()];
            }
        }

        result
    }

    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        if !self.initialized {
            return data.to_vec();
        }

        let mut result = data.to_vec();

        for round in (0..self.key_schedule.len().min(result.len())).rev() {
            for (i, byte) in result.iter_mut().enumerate() {
                *byte ^= self.key_schedule[round][i % self.key_schedule[round].len()];

                let mut inv_table = [0u8; 256];
                let table_idx = (round + i) % self.substitution_tables.len();
                for (j, &val) in self.substitution_tables[table_idx].iter().enumerate() {
                    inv_table[val as usize] = j as u8;
                }
                *byte = inv_table[*byte as usize];
            }
        }

        result
    }

    pub fn encrypt_string(&self, s: &str) -> Vec<u8> {
        self.encrypt(s.as_bytes())
    }

    pub fn decrypt_string(&self, data: &[u8]) -> Result<String, String> {
        let decrypted = self.decrypt(data);
        String::from_utf8(decrypted)
            .map_err(|e| format!("UTF-8 error: {}", e))
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
}

impl Default for WhiteBoxCrypto {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whitebox_creation() {
        let crypto = WhiteBoxCrypto::new();
        assert!(crypto.is_initialized());
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let crypto = WhiteBoxCrypto::new();
        let original = b"Hello, SantaCore!";
        let encrypted = crypto.encrypt(original);
        let decrypted = crypto.decrypt(&encrypted);
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_string_encrypt_decrypt() {
        let crypto = WhiteBoxCrypto::new();
        let original = "Test string encryption";
        let encrypted = crypto.encrypt_string(original);
        let decrypted = crypto.decrypt_string(&encrypted).unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_different_inputs_different_outputs() {
        let crypto = WhiteBoxCrypto::new();
        let enc1 = crypto.encrypt(b"input1");
        let enc2 = crypto.encrypt(b"input2");
        assert_ne!(enc1, enc2);
    }

    #[test]
    fn test_empty_input() {
        let crypto = WhiteBoxCrypto::new();
        let encrypted = crypto.encrypt(b"");
        let decrypted = crypto.decrypt(&encrypted);
        assert!(decrypted.is_empty());
    }
}
