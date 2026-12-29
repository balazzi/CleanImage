//! Zero-Dependency Raw JNI ABI Shim for Android (Kotlin: com.sovereign.evocrypt.EvoCryptAndroidShield)

use core::ffi::c_void;
use crate::ffi::evocrypt_ffi_ratchet_and_mask;

#[repr(C)]
pub struct JNINativeInterface {
    _pad0: [*const c_void; 171],
    pub get_array_length: extern "system" fn(*mut *const JNINativeInterface, *mut c_void) -> i32,
    _pad1: [*const c_void; 12],
    pub get_byte_array_elements: extern "system" fn(*mut *const JNINativeInterface, *mut c_void, *mut u8) -> *mut i8,
    _pad2: [*const c_void; 2],
    pub get_int_array_elements: extern "system" fn(*mut *const JNINativeInterface, *mut c_void, *mut u8) -> *mut i32,
    _pad3: [*const c_void; 4],
    pub release_byte_array_elements: extern "system" fn(*mut *const JNINativeInterface, *mut c_void, *mut i8, i32),
    _pad4: [*const c_void; 2],
    pub release_int_array_elements: extern "system" fn(*mut *const JNINativeInterface, *mut c_void, *mut i32, i32),
}

type JNIEnv = *mut *const JNINativeInterface;

#[no_mangle]
pub extern "system" fn Java_com_sovereign_evocrypt_EvoCryptAndroidShield_evocryptFfiRatchetAndMask(
    env: JNIEnv,
    _class: *mut c_void,
    seed_arr: *mut c_void,
    epoch: i64,
    fault_shard: i32,
    fault_delta: i16,
    out_key_arr: *mut c_void,
    out_healed_arr: *mut c_void,
) -> i32 {
    if env.is_null() || seed_arr.is_null() || out_key_arr.is_null() || out_healed_arr.is_null() {
        return 0xFF01u32 as i32;
    }
    unsafe {
        let vtbl = &**env;
        let seed_len = (vtbl.get_array_length)(env, seed_arr);
        let key_len = (vtbl.get_array_length)(env, out_key_arr);
        let heal_len = (vtbl.get_array_length)(env, out_healed_arr);
        if seed_len < 32 || key_len < 32 || heal_len < 1 {
            return 0xFF01u32 as i32;
        }
        let seed_ptr = (vtbl.get_byte_array_elements)(env, seed_arr, core::ptr::null_mut());
        let key_ptr = (vtbl.get_byte_array_elements)(env, out_key_arr, core::ptr::null_mut());
        let heal_ptr = (vtbl.get_int_array_elements)(env, out_healed_arr, core::ptr::null_mut());

        let rc = evocrypt_ffi_ratchet_and_mask(
            seed_ptr as *const u8,
            seed_len as usize,
            epoch as u64,
            fault_shard as u32,
            fault_delta as u16,
            key_ptr as *mut u8,
            heal_ptr as *mut u32,
        );

        // Mode 2 (JNI_ABORT) on read-only input seed; Mode 0 (commit & free) on outputs
        (vtbl.release_byte_array_elements)(env, seed_arr, seed_ptr, 2);
        (vtbl.release_byte_array_elements)(env, out_key_arr, key_ptr, 0);
        (vtbl.release_int_array_elements)(env, out_healed_arr, heal_ptr, 0);
        rc as i32
    }
}
