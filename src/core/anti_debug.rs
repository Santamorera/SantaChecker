use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sha2::{Sha256, Digest};

const DEBUG_CHECK_INTERVAL_MS: u64 = 1000;
const TIMING_THRESHOLD_MS: u64 = 100;

#[derive(Clone, Debug)]
pub struct DebuggerInfo {
    pub debugger_type: DebuggerType,
    pub pid: Option<u32>,
    pub details: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DebuggerType {
    WindowsNative,
    Gdb,
    Lldb,
    Frida,
    CheatEngine,
    Ida,
    Ghidra,
    VisualStudio,
    Unknown(String),
}

#[derive(Clone, Debug)]
pub struct AntiDebugReport {
    pub debugger_detected: bool,
    pub detected_debuggers: Vec<DebuggerInfo>,
    pub timing_anomaly: bool,
    pub breakpoints_detected: bool,
    pub check_timestamp: u64,
}

pub struct AntiDebugManager {
    stop_flag: Arc<AtomicBool>,
    last_report: Option<AntiDebugReport>,
    #[cfg(target_os = "windows")]
    known_debugger_processes: HashSet<String>,
    timing_check_count: u64,
}

impl AntiDebugManager {
    pub fn new() -> Self {
        let mut known_debugger_processes = HashSet::new();

        #[cfg(target_os = "windows")]
        {
            known_debugger_processes.insert("x64dbg.exe".to_string());
            known_debugger_processes.insert("x32dbg.exe".to_string());
            known_debugger_processes.insert("ollydbg.exe".to_string());
            known_debugger_processes.insert("ida.exe".to_string());
            known_debugger_processes.insert("ida64.exe".to_string());
            known_debugger_processes.insert("ghidra.exe".to_string());
            known_debugger_processes.insert("gdb.exe".to_string());
            known_debugger_processes.insert("frida.exe".to_string());
            known_debugger_processes.insert("frida-trace.exe".to_string());
            known_debugger_processes.insert("cheatengine.exe".to_string());
            known_debugger_processes.insert("devenv.exe".to_string());
            known_debugger_processes.insert("windbg.exe".to_string());
            known_debugger_processes.insert("cdb.exe".to_string());
            known_debugger_processes.insert("ntsd.exe".to_string());
        }

        Self {
            stop_flag: Arc::new(AtomicBool::new(false)),
            last_report: None,
            known_debugger_processes,
            timing_check_count: 0,
        }
    }

    pub fn check(&mut self) -> AntiDebugReport {
        let mut detected_debuggers = Vec::new();
        let mut timing_anomaly = false;
        let mut breakpoints_detected = false;

        #[cfg(target_os = "windows")]
        {
            if let Some(info) = self.check_windows_debugger() {
                detected_debuggers.push(info);
            }
            if let Some(info) = self.check_remote_debugger() {
                detected_debuggers.push(info);
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(info) = self.check_ptrace() {
                detected_debuggers.push(info);
            }
            if let Some(info) = self.check_proc_status() {
                detected_debuggers.push(info);
            }
        }

        if self.check_timing_anomaly() {
            timing_anomaly = true;
        }

        if self.check_breakpoints() {
            breakpoints_detected = true;
        }

        #[cfg(target_os = "windows")]
        {
            if let Some(info) = self.check_debugger_processes() {
                detected_debuggers.push(info);
            }
        }

        if let Some(info) = self.check_hardware_breakpoints() {
            detected_debuggers.push(info);
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let report = AntiDebugReport {
            debugger_detected: !detected_debuggers.is_empty(),
            detected_debuggers,
            timing_anomaly,
            breakpoints_detected,
            check_timestamp: now,
        };

        self.last_report = Some(report.clone());
        report
    }

    #[cfg(target_os = "windows")]
    fn check_windows_debugger(&self) -> Option<DebuggerInfo> {
        use winapi::um::debugapi::IsDebuggerPresent;

        unsafe {
            if IsDebuggerPresent() != 0 {
                return Some(DebuggerInfo {
                    debugger_type: DebuggerType::WindowsNative,
                    pid: None,
                    details: "IsDebuggerPresent() returned TRUE".to_string(),
                });
            }
        }

        None
    }

    #[cfg(target_os = "windows")]
    fn check_remote_debugger(&self) -> Option<DebuggerInfo> {
        use winapi::um::processthreadsapi::GetCurrentProcess;
        use winapi::um::debugapi::CheckRemoteDebuggerPresent;

        unsafe {
            let mut is_debugged: i32 = 0;
            let result = CheckRemoteDebuggerPresent(
                GetCurrentProcess(),
                &mut is_debugged,
            );

            if result != 0 && is_debugged != 0 {
                return Some(DebuggerInfo {
                    debugger_type: DebuggerType::WindowsNative,
                    pid: None,
                    details: "Remote debugger detected via CheckRemoteDebuggerPresent".to_string(),
                });
            }
        }

        None
    }

    #[cfg(target_os = "linux")]
    fn check_ptrace(&self) -> Option<DebuggerInfo> {
        unsafe {
            let result = libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            if result == -1 {
                return Some(DebuggerInfo {
                    debugger_type: DebuggerType::Gdb,
                    pid: None,
                    details: "ptrace(PTRACE_TRACEME) failed - debugger attached".to_string(),
                });
            }
            libc::ptrace(libc::PTRACE_DETACH, 0, 0, 0);
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn check_proc_status(&self) -> Option<DebuggerInfo> {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if line.starts_with("TracerPid:") {
                    if let Some(pid_str) = line.split_whitespace().nth(1) {
                        if let Ok(pid) = pid_str.parse::<u32>() {
                            if pid != 0 {
                                return Some(DebuggerInfo {
                                    debugger_type: DebuggerType::Gdb,
                                    pid: Some(pid),
                                    details: format!("TracerPid={} - debugger attached", pid),
                                });
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn check_timing_anomaly(&mut self) -> bool {
        self.timing_check_count += 1;
        let start = Instant::now();

        let mut hasher = Sha256::new();
        for i in 0u32..1000 {
            hasher.update(i.to_le_bytes());
        }
        let _ = hasher.finalize();

        let elapsed = start.elapsed();
        elapsed.as_millis() > TIMING_THRESHOLD_MS as u128
    }

    fn check_breakpoints(&self) -> bool {
        false
    }

    #[cfg(target_os = "windows")]
    fn check_debugger_processes(&self) -> Option<DebuggerInfo> {
        None
    }

    fn check_hardware_breakpoints(&self) -> Option<DebuggerInfo> {
        None
    }

    pub fn start_monitoring(&mut self) -> Arc<AtomicBool> {
        let stop_flag = self.stop_flag.clone();
        let check_interval = Duration::from_millis(DEBUG_CHECK_INTERVAL_MS);

        thread::spawn(move || {
            let mut anti_debug = AntiDebugManager::new();

            while !stop_flag.load(Ordering::Relaxed) {
                let report = anti_debug.check();

                if report.debugger_detected {
                    crate::utils::logger::log_security_event(
                        "DEBUGGER_DETECTED",
                        &format!("Debugger detected: {:?}", report.detected_debuggers),
                    );

                    crate::core::response::trigger_response(
                        crate::core::response::ThreatLevel::High,
                        "Anti-Debug: debugger detected",
                    );
                }

                if report.timing_anomaly {
                    crate::utils::logger::log_security_event(
                        "TIMING_ANOMALY",
                        "Timing attack detected",
                    );
                }

                thread::sleep(check_interval);
            }
        });

        self.stop_flag.clone()
    }

    pub fn stop_monitoring(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    pub fn spawn_self_debugger() -> Result<(), String> {
        Ok(())
    }

    pub fn last_report(&self) -> Option<&AntiDebugReport> {
        self.last_report.as_ref()
    }
}

impl Default for AntiDebugManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anti_debug_creation() {
        let manager = AntiDebugManager::new();
        assert!(manager.last_report.is_none());
    }

    #[test]
    fn test_check_returns_report() {
        let mut manager = AntiDebugManager::new();
        let report = manager.check();
        assert!(report.check_timestamp > 0);
    }

    #[test]
    fn test_timing_check() {
        let mut manager = AntiDebugManager::new();
        let _ = manager.check_timing_anomaly();
    }

    #[test]
    fn test_known_debugger_processes() {
        let manager = AntiDebugManager::new();
        assert!(manager.known_debugger_processes.contains("x64dbg.exe"));
        assert!(manager.known_debugger_processes.contains("ollydbg.exe"));
        assert!(manager.known_debugger_processes.contains("ida.exe"));
        assert!(manager.known_debugger_processes.contains("cheatengine.exe"));
    }

    #[test]
    fn test_breakpoint_detection() {
        let manager = AntiDebugManager::new();
        let detected = manager.check_breakpoints();
        assert!(!detected);
    }
}
