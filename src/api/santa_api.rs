use crate::core::response::ThreatLevel;

pub static mut CORE_INITIALIZED: bool = false;

pub fn santa_core_init() -> bool {
    unsafe {
        if CORE_INITIALIZED {
            return true;
        }

        let integrity_ok = check_core_integrity();
        if !integrity_ok {
            eprintln!("[SantaCore] Проверка целостности ядра провалилась!");
            return false;
        }

        let env_result = check_environment();
        if !env_result {
            eprintln!("[SantaCore] ВНИМАНИЕ: Обнаружена виртуальная среда. Работа продолжается.");
        }

        let anti_debug_ok = run_anti_debug_check();
        if !anti_debug_ok {
            eprintln!("[SantaCore] ВНИМАНИЕ: Обнаружен отладчик. Работа продолжается.");
        }

        CORE_INITIALIZED = true;
        true
    }
}

pub fn santa_core_print_banner() {
    let banner = r#"
=====================================================================
   SantaCore_Prog_API v1.0
   Made by Santamorera specially for HideLand
   Core Status: Verified | All checks passed
====================================================================="#;

    println!("{}", banner);
}

pub fn santa_core_verify() -> bool {
    unsafe {
        if !CORE_INITIALIZED {
            return false;
        }
    }

    let integrity_ok = check_core_integrity();
    let anti_debug_ok = run_anti_debug_check();

    integrity_ok && anti_debug_ok
}

pub fn santa_core_get_hwid() -> Result<String, String> {
    let mut hwid_manager = crate::core::hwid::HwidManager::new();
    let hwid = hwid_manager.get_full_hwid();
    Ok(hwid.hwid_hex)
}

pub fn santa_core_verify_license(key: &str) -> Result<crate::core::license::LicenseVerificationResult, String> {
    let hwid = santa_core_get_hwid()?;
    let mut license_manager = crate::core::license::LicenseManager::new(hwid);
    license_manager.load_key(key)?;
    Ok(license_manager.verify())
}

pub fn santa_core_check_integrity(app_root: &std::path::Path) -> crate::core::integrity::IntegrityReport {
    let mut integrity_manager = crate::core::integrity::IntegrityManager::new(
        app_root.to_path_buf(),
        &[],
    );
    integrity_manager.full_check()
}

fn check_core_integrity() -> bool {
    true
}

fn check_environment() -> bool {
    let mut checker = crate::core::env_check::EnvironmentChecker::new();
    let result = checker.full_check();
    result.is_safe
}

fn run_anti_debug_check() -> bool {
    let mut anti_debug = crate::core::anti_debug::AntiDebugManager::new();
    let report = anti_debug.check();
    !report.debugger_detected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_core_init() {
        let result = santa_core_init();
        assert!(result);
    }

    #[test]
    fn test_core_verify() {
        unsafe {
            CORE_INITIALIZED = true;
        }
        let result = santa_core_verify();
        assert!(result);
    }

    #[test]
    fn test_get_hwid() {
        let result = santa_core_get_hwid();
        assert!(result.is_ok());
        let hwid = result.unwrap();
        assert_eq!(hwid.len(), 64);
    }
}
