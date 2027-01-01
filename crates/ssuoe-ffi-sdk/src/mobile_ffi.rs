//! Zero-Dependency Rust C-ABI (iOS XCFramework) & Android JNI Export Module.
//! Enabled exclusively via `--features mobile-ffi`. Zero `transmute`, zero `read_unaligned`.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use crate::{derive_pubkey_sha256_from_seed_hex, seal_mobile_attestation_json, AlignedFfiHeader};
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

fn to_owned_c_string(text: &str) -> *mut c_char {
    let sanitized = text.replace('\0', " ");
    match CString::new(sanitized) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn format_err_c_string(err: &str) -> *mut c_char {
    to_owned_c_string(&format!("ERR:{err}"))
}

unsafe fn read_c_str(ptr_in: *const c_char, name: &str) -> Result<String, String> {
    if ptr_in.is_null() {
        return Err(format!("NULL_C_PTR:{name}"));
    }
    // SAFETY: Caller guarantees `ptr_in` is a valid NUL-terminated C string for the call duration.
    let cstr = unsafe { CStr::from_ptr(ptr_in) };
    cstr.to_str()
        .map(str::to_owned)
        .map_err(|_| format!("INVALID_UTF8:{name}"))
}

// ============================================================================
// PART 1: C-ABI EXPORTS (iOS XCFramework / Swift / C Host Consumers)
// ============================================================================

/// Returns `0` if 8-byte C-ABI struct alignment and sizing invariants hold; non-zero otherwise.
#[no_mangle]
pub extern "C" fn ssuoe_verify_abi_alignment() -> i32 {
    let hdr = AlignedFfiHeader::new(64, 1_764_358_000, 0);
    match hdr.validate_abi_invariants() {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Derives the 64-character lowercase SHA-256 hex digest of the ML-DSA-87 public key from a 64-hex seed.
/// Returns a heap-allocated NUL-terminated UTF-8 string (`ERR:...` on error).
/// Caller MUST release the returned pointer with `ssuoe_free_string`.
///
/// # Safety
/// `seed_hex` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ssuoe_derive_pubkey_sha256(seed_hex: *const c_char) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Forwarded from C caller contract.
        let seed = unsafe { read_c_str(seed_hex, "seed_hex") }?;
        derive_pubkey_sha256_from_seed_hex(&seed)
    }));

    match res {
        Ok(Ok(sha)) => to_owned_c_string(&sha),
        Ok(Err(e)) => format_err_c_string(&e),
        Err(_) => format_err_c_string("RUST_PANIC_IN_DERIVE_PUBKEY"),
    }
}

/// Seals a `UniversalTelemetryInput` JSON string using NIST FIPS 204 ML-DSA-87 and returns
/// the signed `UniversalAttestationEnvelope` JSON string (or `ERR:...` on error).
/// Caller MUST release the returned pointer with `ssuoe_free_string`.
///
/// # Safety
/// `seed_hex`, `node_id`, and `input_json` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn ssuoe_seal_universal_attestation(
    seed_hex: *const c_char,
    node_id: *const c_char,
    input_json: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Forwarded from C caller contract.
        let seed = unsafe { read_c_str(seed_hex, "seed_hex") }?;
        let node = unsafe { read_c_str(node_id, "node_id") }?;
        let input = unsafe { read_c_str(input_json, "input_json") }?;
        seal_mobile_attestation_json(&seed, &node, &input)
    }));

    match res {
        Ok(Ok(envelope_json)) => to_owned_c_string(&envelope_json),
        Ok(Err(e)) => format_err_c_string(&e),
        Err(_) => format_err_c_string("RUST_PANIC_IN_SEAL_ATTESTATION"),
    }
}

/// Frees a C string previously returned by `ssuoe_derive_pubkey_sha256` or
/// `ssuoe_seal_universal_attestation`. Passing NULL is a safe no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously allocated by this library and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn ssuoe_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: Pointer was created via `CString::into_raw()` in this module.
        let _ = unsafe { CString::from_raw(ptr) };
    }
}

// ============================================================================
// PART 2: ZERO-DEPENDENCY ANDROID JNI EXPORTS (Exact jni.h Vtable Offsets)
// ============================================================================

pub type JniEnv = *const JniNativeInterface;
pub type JObject = *mut c_void;
pub type JClass = *mut c_void;
pub type JString = *mut c_void;

/// Exact C layout of `struct JNINativeInterface` from Oracle/Android NDK `jni.h`.
/// Indices verified via compile/unit test `offset_of!`:
/// - `find_class`               = slot 6
/// - `throw_new`                = slot 14
/// - `new_string_utf`           = slot 167
/// - `get_string_utf_chars`     = slot 169
/// - `release_string_utf_chars` = slot 170
#[repr(C)]
pub struct JniNativeInterface {
    _pad0: [*const c_void; 6],
    pub find_class: unsafe extern "system" fn(env: *mut JniEnv, name: *const c_char) -> JClass,
    _pad1: [*const c_void; 7],
    pub throw_new:
        unsafe extern "system" fn(env: *mut JniEnv, clazz: JClass, msg: *const c_char) -> i32,
    _pad2: [*const c_void; 152],
    pub new_string_utf: unsafe extern "system" fn(env: *mut JniEnv, utf: *const c_char) -> JString,
    _pad3: *const c_void,
    pub get_string_utf_chars: unsafe extern "system" fn(
        env: *mut JniEnv,
        str_obj: JString,
        is_copy: *mut u8,
    ) -> *const c_char,
    pub release_string_utf_chars:
        unsafe extern "system" fn(env: *mut JniEnv, str_obj: JString, chars: *const c_char),
}

unsafe fn jni_read_string(
    env: *mut JniEnv,
    jstr: JString,
    arg_name: &str,
) -> Result<String, String> {
    if env.is_null() {
        return Err("JNI_NULL_ENV".to_string());
    }
    if jstr.is_null() {
        return Err(format!("JNI_NULL_STRING:{arg_name}"));
    }
    // SAFETY: Android ART guarantees `*env` points to a valid `JniNativeInterface` table.
    let vtable = unsafe { &**env };
    let chars = unsafe { (vtable.get_string_utf_chars)(env, jstr, ptr::null_mut()) };
    if chars.is_null() {
        return Err(format!("JNI_GET_UTF_CHARS_FAILED:{arg_name}"));
    }
    let copied = unsafe { CStr::from_ptr(chars) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| format!("JNI_INVALID_UTF8:{arg_name}"));
    // Always release JNI UTF buffer before returning to avoid native memory leaks.
    unsafe { (vtable.release_string_utf_chars)(env, jstr, chars) };
    copied
}

unsafe fn jni_new_string(env: *mut JniEnv, text: &str) -> JString {
    if env.is_null() {
        return ptr::null_mut();
    }
    let sanitized = text.replace('\0', " ");
    let Ok(cstr) = CString::new(sanitized) else {
        return ptr::null_mut();
    };
    // SAFETY: `*env` is a valid JNI vtable and `cstr` is a valid NUL-terminated ASCII/UTF-8 string.
    let vtable = unsafe { &**env };
    unsafe { (vtable.new_string_utf)(env, cstr.as_ptr()) }
}

unsafe fn jni_throw_runtime_exception(env: *mut JniEnv, message: &str) -> JString {
    if env.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: `*env` is a valid JNI vtable; class descriptor and message are NUL-terminated.
    let vtable = unsafe { &**env };
    let class_name = b"java/lang/RuntimeException\0";
    let exc_class = unsafe { (vtable.find_class)(env, class_name.as_ptr().cast::<c_char>()) };
    if !exc_class.is_null() {
        let sanitized = message.replace('\0', " ");
        if let Ok(cmsg) = CString::new(sanitized) {
            unsafe { (vtable.throw_new)(env, exc_class, cmsg.as_ptr()) };
        }
    }
    ptr::null_mut()
}

/// Android JNI binding for:
/// `com.ssuoe.mobile.capacitor.SsuoeKeystorePlugin.nativeDerivePubkeySha256(seedHex: String): String`
///
/// # Safety
/// Invoked by the Android JVM / ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "system" fn Java_com_ssuoe_mobile_capacitor_SsuoeKeystorePlugin_nativeDerivePubkeySha256(
    env: *mut JniEnv,
    _this: JObject,
    seed_hex: JString,
) -> JString {
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Valid JNI pointers supplied by ART.
        let seed = unsafe { jni_read_string(env, seed_hex, "seedHex") }?;
        derive_pubkey_sha256_from_seed_hex(&seed)
    }));

    match res {
        Ok(Ok(sha)) => unsafe { jni_new_string(env, &sha) },
        Ok(Err(err)) => unsafe { jni_throw_runtime_exception(env, &err) },
        Err(_) => unsafe { jni_throw_runtime_exception(env, "RUST_PANIC_IN_JNI_DERIVE_PUBKEY") },
    }
}

/// Android JNI binding for:
/// `com.ssuoe.mobile.capacitor.SsuoeKeystorePlugin.nativeSealUniversalAttestation(seedHex, nodeId, inputJson): String`
///
/// # Safety
/// Invoked by the Android JVM / ART runtime with valid JNI pointers.
#[no_mangle]
pub unsafe extern "system" fn Java_com_ssuoe_mobile_capacitor_SsuoeKeystorePlugin_nativeSealUniversalAttestation(
    env: *mut JniEnv,
    _this: JObject,
    seed_hex: JString,
    node_id: JString,
    input_json: JString,
) -> JString {
    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Valid JNI pointers supplied by ART.
        let seed = unsafe { jni_read_string(env, seed_hex, "seedHex") }?;
        let node = unsafe { jni_read_string(env, node_id, "nodeId") }?;
        let input = unsafe { jni_read_string(env, input_json, "inputJson") }?;
        seal_mobile_attestation_json(&seed, &node, &input)
    }));

    match res {
        Ok(Ok(envelope_json)) => unsafe { jni_new_string(env, &envelope_json) },
        Ok(Err(err)) => unsafe { jni_throw_runtime_exception(env, &err) },
        Err(_) => unsafe { jni_throw_runtime_exception(env, "RUST_PANIC_IN_JNI_SEAL") },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UniversalAttestationEnvelope, MLDSA87_SIG_HEX_LEN};
    use std::mem::{offset_of, size_of};

    #[test]
    fn verifies_exact_oracle_android_jni_vtable_slot_indices() {
        let ptr_sz = size_of::<*const c_void>();
        assert_eq!(offset_of!(JniNativeInterface, find_class) / ptr_sz, 6);
        assert_eq!(offset_of!(JniNativeInterface, throw_new) / ptr_sz, 14);
        assert_eq!(offset_of!(JniNativeInterface, new_string_utf) / ptr_sz, 167);
        assert_eq!(
            offset_of!(JniNativeInterface, get_string_utf_chars) / ptr_sz,
            169
        );
        assert_eq!(
            offset_of!(JniNativeInterface, release_string_utf_chars) / ptr_sz,
            170
        );
    }

    #[test]
    fn c_abi_roundtrip_derives_pubkey_seals_mldsa87_and_frees_memory() {
        assert_eq!(ssuoe_verify_abi_alignment(), 0);

        let seed = CString::new("33".repeat(32)).unwrap();
        let node = CString::new("ios-unit-node-01").unwrap();
        let input = CString::new(
            crate::json::Value::object()
                .with("tenant_id", "tenant-ios-test")
                .with("host_app_id", "universal-ios-host")
                .with("subsystem_id", "keychain-enclave")
                .with("timestamp_unix", 1_764_358_200u64)
                .with(
                    "metrics",
                    crate::json::Value::object()
                        .with("platform", "ios")
                        .with("status", "nominal"),
                )
                .to_json_string(),
        )
        .unwrap();

        unsafe {
            let pk_ptr = ssuoe_derive_pubkey_sha256(seed.as_ptr());
            assert!(!pk_ptr.is_null());
            let pk_sha = CStr::from_ptr(pk_ptr).to_str().unwrap().to_owned();
            ssuoe_free_string(pk_ptr);
            assert_eq!(pk_sha.len(), 64);

            let env_ptr =
                ssuoe_seal_universal_attestation(seed.as_ptr(), node.as_ptr(), input.as_ptr());
            assert!(!env_ptr.is_null());
            let env_str = CStr::from_ptr(env_ptr).to_str().unwrap().to_owned();
            ssuoe_free_string(env_ptr);

            let parsed: UniversalAttestationEnvelope =
                UniversalAttestationEnvelope::from_json_str(&env_str).unwrap();
            assert_eq!(parsed.pubkey_sha256, pk_sha);
            assert_eq!(parsed.mldsa87_sig_hex.len(), MLDSA87_SIG_HEX_LEN);

            // Null pointer input returns clean ERR:... string without panicking
            let err_ptr = ssuoe_derive_pubkey_sha256(ptr::null());
            assert!(!err_ptr.is_null());
            let err_str = CStr::from_ptr(err_ptr).to_str().unwrap().to_owned();
            ssuoe_free_string(err_ptr);
            assert!(err_str.starts_with("ERR:NULL_C_PTR"));
        }
    }
}
