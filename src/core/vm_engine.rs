use std::collections::HashMap;

const VM_STACK_SIZE: usize = 1024;
const VM_MEMORY_SIZE: usize = 65536;
const VM_MAGIC: u32 = 0x5343564D;

#[derive(Clone, Debug, PartialEq)]
pub enum VmOpcode {
    Push(u64),
    Pop,
    Add,
    Sub,
    Mul,
    Div,
    And,
    Or,
    Xor,
    Not,
    Eq,
    Gt,
    Lt,
    Jmp(u32),
    Jz(u32),
    Jnz(u32),
    Call(u32),
    Ret,
    Load(u32),
    Store(u32),
    Native(u32),
    Encrypt,
    Decrypt,
    Hash,
    Halt,
}

#[derive(Clone, Debug, Default)]
pub struct VmRegisters {
    pub acc: u64,
    pub idx: u64,
    pub base: u64,
    pub flags: u64,
}

#[derive(Clone, Debug)]
pub struct VmContext {
    pub registers: VmRegisters,
    pub stack: Vec<u64>,
    pub memory: Vec<u8>,
    pub instruction_pointer: u32,
    pub halted: bool,
}

#[derive(Clone, Debug)]
pub struct VmProgram {
    pub magic: u32,
    pub instructions: Vec<VmOpcode>,
    pub constants: Vec<Vec<u8>>,
    pub labels: HashMap<String, u32>,
}

#[derive(Clone, Debug)]
pub struct VmExecutionResult {
    pub success: bool,
    pub accumulator: u64,
    pub output: Vec<u8>,
    pub error: Option<String>,
    pub instructions_executed: u64,
    pub execution_time_us: u64,
}

pub struct SantaVm {
    context: VmContext,
    native_functions: HashMap<u32, Box<dyn Fn(&mut VmContext) -> Result<u64, String>>>,
    polymorphic_salt: u64,
}

impl SantaVm {
    pub fn new() -> Self {
        let mut vm = Self {
            context: VmContext {
                registers: VmRegisters::default(),
                stack: Vec::with_capacity(VM_STACK_SIZE),
                memory: vec![0; VM_MEMORY_SIZE],
                instruction_pointer: 0,
                halted: false,
            },
            native_functions: HashMap::new(),
            polymorphic_salt: Self::generate_polymorphic_salt(),
        };

        vm.register_native_functions();
        vm
    }

    fn generate_polymorphic_salt() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        (now ^ (now >> 13).wrapping_mul(0x5bd1e995)) as u64
    }

    fn register_native_functions(&mut self) {
        self.native_functions.insert(0, Box::new(|_ctx| {
            Ok(0x12345678)
        }));

        self.native_functions.insert(1, Box::new(|_ctx| {
            Ok(1)
        }));

        self.native_functions.insert(2, Box::new(|_ctx| {
            Ok(0)
        }));

        self.native_functions.insert(3, Box::new(|_ctx| {
            Ok(0)
        }));
    }

    pub fn execute(&mut self, program: &VmProgram) -> VmExecutionResult {
        use std::time::Instant;
        let start = Instant::now();

        if program.magic != VM_MAGIC {
            return VmExecutionResult {
                success: false,
                accumulator: 0,
                output: Vec::new(),
                error: Some("Invalid VM magic number".to_string()),
                instructions_executed: 0,
                execution_time_us: 0,
            };
        }

        self.context.instruction_pointer = 0;
        self.context.halted = false;
        self.context.stack.clear();
        self.context.registers = VmRegisters::default();

        let mut instruction_count: u64 = 0;

        while !self.context.halted
            && (self.context.instruction_pointer as usize) < program.instructions.len()
        {
            let opcode = &program.instructions[self.context.instruction_pointer as usize];

            match self.execute_instruction(opcode) {
                Ok(_) => {}
                Err(e) => {
                    return VmExecutionResult {
                        success: false,
                        accumulator: self.context.registers.acc,
                        output: Vec::new(),
                        error: Some(format!(
                            "Error at instruction {}: {}",
                            self.context.instruction_pointer, e
                        )),
                        instructions_executed: instruction_count,
                        execution_time_us: start.elapsed().as_micros() as u64,
                    };
                }
            }

            self.context.instruction_pointer += 1;
            instruction_count += 1;

            if instruction_count > 10_000_000 {
                return VmExecutionResult {
                    success: false,
                    accumulator: 0,
                    output: Vec::new(),
                    error: Some("Instruction limit exceeded".to_string()),
                    instructions_executed: instruction_count,
                    execution_time_us: start.elapsed().as_micros() as u64,
                };
            }
        }

        VmExecutionResult {
            success: true,
            accumulator: self.context.registers.acc,
            output: self.context.memory.clone(),
            error: None,
            instructions_executed: instruction_count,
            execution_time_us: start.elapsed().as_micros() as u64,
        }
    }

    fn execute_instruction(
        &mut self,
        opcode: &VmOpcode,
    ) -> Result<(), String> {
        match opcode {
            VmOpcode::Push(value) => {
                if self.context.stack.len() >= VM_STACK_SIZE {
                    return Err("Stack overflow".to_string());
                }
                self.context.stack.push(*value);
            }

            VmOpcode::Pop => {
                self.context.stack.pop()
                    .ok_or("Stack empty on Pop")?;
            }

            VmOpcode::Add => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a.wrapping_add(b));
                self.context.registers.acc = a.wrapping_add(b);
            }

            VmOpcode::Sub => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a.wrapping_sub(b));
                self.context.registers.acc = a.wrapping_sub(b);
            }

            VmOpcode::Mul => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a.wrapping_mul(b));
                self.context.registers.acc = a.wrapping_mul(b);
            }

            VmOpcode::Div => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                if b == 0 {
                    return Err("Division by zero".to_string());
                }
                self.context.stack.push(a / b);
                self.context.registers.acc = a / b;
            }

            VmOpcode::And => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a & b);
            }

            VmOpcode::Or => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a | b);
            }

            VmOpcode::Xor => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(a ^ b);
            }

            VmOpcode::Not => {
                let a = self.context.stack.pop().ok_or("Stack empty")?;
                self.context.stack.push(!a);
            }

            VmOpcode::Eq => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(if a == b { 1 } else { 0 });
            }

            VmOpcode::Gt => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(if a > b { 1 } else { 0 });
            }

            VmOpcode::Lt => {
                let b = self.context.stack.pop().ok_or("Stack empty (b)")?;
                let a = self.context.stack.pop().ok_or("Stack empty (a)")?;
                self.context.stack.push(if a < b { 1 } else { 0 });
            }

            VmOpcode::Jmp(addr) => {
                self.context.instruction_pointer = *addr;
            }

            VmOpcode::Jz(addr) => {
                let cond = self.context.stack.pop().ok_or("Stack empty for Jz")?;
                if cond == 0 {
                    self.context.instruction_pointer = *addr;
                }
            }

            VmOpcode::Jnz(addr) => {
                let cond = self.context.stack.pop().ok_or("Stack empty for Jnz")?;
                if cond != 0 {
                    self.context.instruction_pointer = *addr;
                }
            }

            VmOpcode::Call(addr) => {
                let return_addr = self.context.instruction_pointer + 1;
                self.context.stack.push(return_addr as u64);
                self.context.instruction_pointer = *addr;
            }

            VmOpcode::Ret => {
                let return_addr = self.context.stack.pop()
                    .ok_or("Stack empty for Ret")? as u32;
                self.context.instruction_pointer = return_addr;
            }

            VmOpcode::Load(addr) => {
                if (*addr as usize) + 8 > VM_MEMORY_SIZE {
                    return Err("Memory out of bounds on Load".to_string());
                }
                let value = u64::from_le_bytes(
                    self.context.memory[*addr as usize..*addr as usize + 8]
                        .try_into()
                        .unwrap()
                );
                self.context.stack.push(value);
            }

            VmOpcode::Store(addr) => {
                if (*addr as usize) + 8 > VM_MEMORY_SIZE {
                    return Err("Memory out of bounds on Store".to_string());
                }
                let value = self.context.stack.pop().ok_or("Stack empty for Store")?;
                let bytes = value.to_le_bytes();
                self.context.memory[*addr as usize..*addr as usize + 8]
                    .copy_from_slice(&bytes);
            }

            VmOpcode::Native(func_id) => {
                if let Some(func) = self.native_functions.get(func_id) {
                    let result = func(&mut self.context)?;
                    self.context.stack.push(result);
                } else {
                    return Err(format!("Unknown native function: {}", func_id));
                }
            }

            VmOpcode::Encrypt => {
                let key = self.context.registers.acc;
                for byte in self.context.memory.iter_mut() {
                    *byte ^= (key & 0xFF) as u8;
                }
            }

            VmOpcode::Decrypt => {
                let key = self.context.registers.acc;
                for byte in self.context.memory.iter_mut() {
                    *byte ^= (key & 0xFF) as u8;
                }
            }

            VmOpcode::Hash => {
                use sha2::{Sha256, Digest};
                let mut hasher = Sha256::new();
                hasher.update(&self.context.memory);
                let hash = hasher.finalize();
                let hash_u64 = u64::from_le_bytes(hash[..8].try_into().unwrap());
                self.context.stack.push(hash_u64);
            }

            VmOpcode::Halt => {
                self.context.halted = true;
            }
        }

        Ok(())
    }

    pub fn create_demo_program() -> VmProgram {
        let mut instructions = Vec::new();

        instructions.push(VmOpcode::Push(10));
        instructions.push(VmOpcode::Push(20));
        instructions.push(VmOpcode::Add);
        instructions.push(VmOpcode::Push(3));
        instructions.push(VmOpcode::Mul);
        instructions.push(VmOpcode::Halt);

        VmProgram {
            magic: VM_MAGIC,
            instructions,
            constants: Vec::new(),
            labels: HashMap::new(),
        }
    }
}

impl Default for SantaVm {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vm_creation() {
        let vm = SantaVm::new();
        assert!(vm.context.stack.is_empty());
        assert!(!vm.context.halted);
    }

    #[test]
    fn test_vm_basic_arithmetic() {
        let mut vm = SantaVm::new();

        let program = VmProgram {
            magic: VM_MAGIC,
            instructions: vec![
                VmOpcode::Push(5),
                VmOpcode::Push(3),
                VmOpcode::Add,
                VmOpcode::Halt,
            ],
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(result.success);
        assert_eq!(result.accumulator, 8);
    }

    #[test]
    fn test_vm_multiplication() {
        let mut vm = SantaVm::new();

        let program = VmProgram {
            magic: VM_MAGIC,
            instructions: vec![
                VmOpcode::Push(6),
                VmOpcode::Push(7),
                VmOpcode::Mul,
                VmOpcode::Halt,
            ],
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(result.success);
        assert_eq!(result.accumulator, 42);
    }

    #[test]
    fn test_vm_division_by_zero() {
        let mut vm = SantaVm::new();

        let program = VmProgram {
            magic: VM_MAGIC,
            instructions: vec![
                VmOpcode::Push(10),
                VmOpcode::Push(0),
                VmOpcode::Div,
                VmOpcode::Halt,
            ],
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Division by zero"));
    }

    #[test]
    fn test_vm_invalid_magic() {
        let mut vm = SantaVm::new();

        let program = VmProgram {
            magic: 0x00000000,
            instructions: vec![VmOpcode::Halt],
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("magic number"));
    }

    #[test]
    fn test_vm_demo_program() {
        let mut vm = SantaVm::new();
        let program = SantaVm::create_demo_program();

        let result = vm.execute(&program);
        assert!(result.success);
        assert_eq!(result.accumulator, 90);
    }

    #[test]
    fn test_vm_stack_overflow_protection() {
        let mut vm = SantaVm::new();

        let mut instructions: Vec<VmOpcode> = (0..VM_STACK_SIZE + 10)
            .map(|i| VmOpcode::Push(i as u64))
            .collect();
        instructions.push(VmOpcode::Halt);

        let program = VmProgram {
            magic: VM_MAGIC,
            instructions,
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Stack overflow"));
    }

    #[test]
    fn test_vm_memory_store_load() {
        let mut vm = SantaVm::new();

        let program = VmProgram {
            magic: VM_MAGIC,
            instructions: vec![
                VmOpcode::Push(42),
                VmOpcode::Store(0),
                VmOpcode::Pop,
                VmOpcode::Load(0),
                VmOpcode::Halt,
            ],
            constants: Vec::new(),
            labels: HashMap::new(),
        };

        let result = vm.execute(&program);
        assert!(result.success);
        assert_eq!(result.accumulator, 42);
    }
}
