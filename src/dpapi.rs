//! Windows DPAPI：把会话内容用「当前 Windows 用户的凭据」加密后再落盘。
//! 换用户 / 换机器都解不开，会话文件被拷走也无法直接使用。

use std::os::raw::c_void;

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *mut u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h: *mut c_void) -> *mut c_void;
}

const UI_FORBIDDEN: u32 = 0x1;

/// 加密任意字节；失败返回 None；调用方必须停止保存，不得回退到明文。
pub fn protect(plain: &[u8]) -> Option<Vec<u8>> {
    let blob_in = DataBlob {
        cb_data: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let mut blob_out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &blob_in,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            UI_FORBIDDEN,
            &mut blob_out,
        )
    };
    if ok == 0 || blob_out.pb_data.is_null() {
        return None;
    }
    let out = unsafe {
        std::slice::from_raw_parts(blob_out.pb_data, blob_out.cb_data as usize).to_vec()
    };
    unsafe {
        LocalFree(blob_out.pb_data as *mut c_void);
    }
    Some(out)
}

/// 解密；失败（换用户/换机器/文件损坏）返回 None。
pub fn unprotect(secret: &[u8]) -> Option<Vec<u8>> {
    let blob_in = DataBlob {
        cb_data: secret.len() as u32,
        pb_data: secret.as_ptr() as *mut u8,
    };
    let mut blob_out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &blob_in,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            UI_FORBIDDEN,
            &mut blob_out,
        )
    };
    if ok == 0 || blob_out.pb_data.is_null() {
        return None;
    }
    let out = unsafe {
        std::slice::from_raw_parts(blob_out.pb_data, blob_out.cb_data as usize).to_vec()
    };
    unsafe {
        LocalFree(blob_out.pb_data as *mut c_void);
    }
    Some(out)
}

#[cfg(all(test, windows))]
mod security_tests {
    #[test]
    fn dpapi_round_trips_synthetic_credentials() {
        let plain = b"synthetic-session-token-not-a-real-secret";
        let encrypted = super::protect(plain).expect("Windows DPAPI encryption failed");
        assert_ne!(encrypted.as_slice(), plain);
        assert_eq!(super::unprotect(&encrypted).as_deref(), Some(plain.as_slice()));
    }
}
