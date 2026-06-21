use santa_core::core::integrity::IntegrityManager;
use santa_core::core::hwid::HwidManager;
use santa_core::core::license::LicenseManager;
use santa_core::core::env_check::EnvironmentChecker;
use santa_core::core::anti_debug::AntiDebugManager;
use santa_core::api::santa_api;

pub struct SantaCoreLink {
    initialized: bool,
}

impl SantaCoreLink {
    pub fn new() -> Self {
        Self {
            initialized: false,
        }
    }

    pub fn initialize(&mut self) -> bool {
        if self.initialized {
            return true;
        }

        self.initialized = santa_api::santa_core_init();
        self.initialized
    }

    pub fn print_banner(&self) {
        santa_api::santa_core_print_banner();
    }

    pub fn verify(&self) -> bool {
        santa_api::santa_core_verify()
    }

    pub fn get_hwid(&self) -> Result<String, String> {
        santa_api::santa_core_get_hwid()
    }

    pub fn verify_license(&self, key: &str) -> Result<santa_core::core::license::LicenseVerificationResult, String> {
        santa_api::santa_core_verify_license(key)
    }

    pub fn check_integrity(&self, app_root: &std::path::Path) -> santa_core::core::integrity::IntegrityReport {
        santa_api::santa_core_check_integrity(app_root)
    }

    pub fn check_environment(&self) -> santa_core::core::env_check::EnvironmentCheckResult {
        let mut checker = EnvironmentChecker::new();
        checker.full_check()
    }

    pub fn run_anti_debug(&self) -> santa_core::core::anti_debug::AntiDebugReport {
        let mut anti_debug = AntiDebugManager::new();
        anti_debug.check()
    }
}

impl Default for SantaCoreLink {
    fn default() -> Self {
        Self::new()
    }
}
