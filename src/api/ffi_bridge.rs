use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static FFI_INITIALIZED: AtomicBool = AtomicBool::new(false);

#[no_mangle]
pub extern "C" fn santa_core_ffi_init() -> bool {
    if FFI_INITIALIZED.load(Ordering::Relaxed) {
        return true;
    }

    let result = crate::api::santa_api::santa_core_init();
    FFI_INITIALIZED.store(true, Ordering::Relaxed);
    result
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_verify() -> bool {
    crate::api::santa_api::santa_core_verify()
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_get_hwid(buffer: *mut c_char, buffer_size: usize) -> bool {
    let hwid = match crate::api::santa_api::santa_core_get_hwid() {
        Ok(h) => h,
        Err(_) => return false,
    };

    let c_string = match CString::new(hwid) {
        Ok(s) => s,
        Err(_) => return false,
    };

    unsafe {
        if buffer.is_null() {
            return false;
        }

        let src = c_string.as_ptr();
        let dst = buffer as *mut u8;
        let len = libc::strlen(src).min(buffer_size - 1);

        std::ptr::copy_nonoverlapping(src as *const u8, dst, len);
        *dst.add(len) = 0;
    }

    true
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_verify_license(key: *const c_char) -> bool {
    let key_str = unsafe {
        if key.is_null() {
            return false;
        }
        match CStr::from_ptr(key).to_str() {
            Ok(s) => s,
            Err(_) => return false,
        }
    };

    match crate::api::santa_api::santa_core_verify_license(key_str) {
        Ok(result) => result.status == crate::core::license::LicenseStatus::Active,
        Err(_) => false,
    }
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_check_integrity(app_root: *const c_char) -> bool {
    let root_str = unsafe {
        if app_root.is_null() {
            return false;
        }
        match CStr::from_ptr(app_root).to_str() {
            Ok(s) => s,
            Err(_) => return false,
        }
    };

    let path = std::path::Path::new(root_str);
    let report = crate::api::santa_api::santa_core_check_integrity(path);
    report.all_passed
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_print_banner() {
    crate::api::santa_api::santa_core_print_banner();
}

#[no_mangle]
pub extern "C" fn santa_core_ffi_get_version() -> *const c_char {
    static VERSION: &[u8] = b"1.0.0\0";
    VERSION.as_ptr() as *const c_char
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ffi_init() {
        let result = santa_core_ffi_init();
        assert!(result);
    }

    #[test]
    fn test_ffi_verify() {
        FFI_INITIALIZED.store(true, Ordering::Relaxed);
        let result = santa_core_ffi_verify();
        assert!(result);
    }

    #[test]
    fn test_ffi_get_version() {
        let version = santa_core_ffi_get_version();
        assert!(!version.is_null());
    }
}
