//! SSUOE v4.0 — Domain-Agnostic Universal Host FFI SDK & Production ML-DSA-87 Signer Binding.
#![cfg_attr(not(feature = "mobile-ffi"), forbid(unsafe_code))]
#![cfg_attr(feature = "mobile-ffi", deny(unsafe_code))]

#[cfg(feature = "mobile-ffi")]
pub mod mobile_ffi;

pub mod json;

use json::Value;
use ssuoe_core::ct::{from_hex, to_hex_lower, zeroize_slice};
use ssuoe_core::ml_dsa_87::{self, PK_BYTES, SIG_BYTES, SK_BYTES};
use ssuoe_core::sha256::sha256_hex;
use std::collections::HashMap;
use std::mem::{align_of, size_of};
use std::sync::{Mutex, OnceLock};

/// Domain-agnostic magic identifier: ASCII "SSUOEV4\0"
pub const SSUOE_FFI_MAGIC: u64 = 0x5353_554F_4556_3400;
/// NIST FIPS 204 ML-DSA-87 signature length (4,627 bytes = 9,254 hex chars)
pub const MLDSA87_SIG_HEX_LEN: usize = SIG_BYTES * 2;
/// Maximum payload frame accepted across the FFI boundary (1 MiB)
pub const MAX_FFI_PAYLOAD_BYTES: usize = 1_048_576;
/// FIPS 204 domain separation context for universal host attestations
pub const ATTESTATION_SIGNING_CTX: &[u8] = b"ssuoe.v4.universal-attestation";

/// Strict 8-byte aligned, 32-byte padded C-ABI header eliminating unaligned pointer faults
/// across x86_64 Windows/Linux, Android arm64-v8a, and Apple ARM64 runtimes.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignedFfiHeader {
    pub magic: u64,
    pub payload_len: u64,
    pub timestamp_unix: u64,
    pub flags: u64,
}

impl AlignedFfiHeader {
    pub const fn new(payload_len: u64, timestamp_unix: u64, flags: u64) -> Self {
        Self {
            magic: SSUOE_FFI_MAGIC,
            payload_len,
            timestamp_unix,
            flags,
        }
    }

    /// Runtime verification of 8-byte C-ABI pointer alignment and struct sizing invariants.
    pub fn validate_abi_invariants(&self) -> Result<(), String> {
        if align_of::<Self>() != 8 {
            return Err(format!(
                "ABI_ALIGN_MISMATCH: expected 8, got {}",
                align_of::<Self>()
            ));
        }
        if size_of::<Self>() != 32 {
            return Err(format!(
                "ABI_SIZE_MISMATCH: expected 32, got {}",
                size_of::<Self>()
            ));
        }
        let ptr_addr = (self as *const Self) as usize;
        if (ptr_addr & 7) != 0 {
            return Err(format!("UNALIGNED_HEADER_POINTER: 0x{ptr_addr:x}"));
        }
        if self.magic != SSUOE_FFI_MAGIC {
            return Err("INVALID_SSUOE_FFI_MAGIC".to_string());
        }
        if (self.payload_len as usize) > MAX_FFI_PAYLOAD_BYTES {
            return Err(format!("PAYLOAD_LIMIT_EXCEEDED: {}", self.payload_len));
        }
        Ok(())
    }
}

/// Pluggable backend trait bound to `SsuoeCoreSigner` in production.
pub trait PqcSignerBackend: Send + Sync {
    fn sha256_hex(&self, data: &[u8]) -> String;
    fn mldsa87_sign_hex(&self, data: &[u8]) -> Result<String, String>;
    fn mldsa87_verify_hex(&self, data: &[u8], sig_hex: &str) -> bool;
    fn public_key_sha256(&self) -> String;
}

/// Concrete production signer binding `ssuoe-core` FIPS 204 ML-DSA-87 into any host application.
/// Secret key material is scrubbed in memory on `Drop`.
pub struct SsuoeCoreSigner {
    public_key: [u8; PK_BYTES],
    secret_key: [u8; SK_BYTES],
    pk_sha256: String,
}

impl Drop for SsuoeCoreSigner {
    fn drop(&mut self) {
        zeroize_slice(&mut self.secret_key);
    }
}

impl SsuoeCoreSigner {
    /// Derives a production FIPS 204 ML-DSA-87 signer from a 32-byte root/node seed `xi`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let kp = ml_dsa_87::keygen_from_seed(seed);
        let pk_sha256 = sha256_hex(&kp.public_key);
        Self {
            public_key: kp.public_key,
            secret_key: kp.secret_key,
            pk_sha256,
        }
    }

    /// Loads an explicit keypair and enforces an immediate self-consistency signature check.
    pub fn from_keypair(
        public_key: [u8; PK_BYTES],
        secret_key: [u8; SK_BYTES],
    ) -> Result<Self, &'static str> {
        let probe = b"ssuoe.v4.keypair-self-test";
        let sig = ml_dsa_87::sign(&secret_key, probe, ATTESTATION_SIGNING_CTX, &[0u8; 32])?;
        if !ml_dsa_87::verify(&public_key, probe, ATTESTATION_SIGNING_CTX, &sig) {
            return Err("MLDSA87_KEYPAIR_MISMATCH");
        }
        let pk_sha256 = sha256_hex(&public_key);
        Ok(Self {
            public_key,
            secret_key,
            pk_sha256,
        })
    }

    pub fn public_key_bytes(&self) -> &[u8; PK_BYTES] {
        &self.public_key
    }

    /// Independently verifies a sealed `UniversalAttestationEnvelope` against this signer's public key.
    pub fn verify_envelope(&self, envelope: &UniversalAttestationEnvelope) -> bool {
        if envelope.pubkey_sha256 != self.pk_sha256 {
            return false;
        }
        let payload_bytes = envelope.payload_json.to_json_bytes();
        if sha256_hex(&payload_bytes) != envelope.event_hash {
            return false;
        }
        self.mldsa87_verify_hex(&payload_bytes, &envelope.mldsa87_sig_hex)
    }
}

impl PqcSignerBackend for SsuoeCoreSigner {
    fn sha256_hex(&self, data: &[u8]) -> String {
        sha256_hex(data)
    }

    fn mldsa87_sign_hex(&self, data: &[u8]) -> Result<String, String> {
        let sig = ml_dsa_87::sign(&self.secret_key, data, ATTESTATION_SIGNING_CTX, &[0u8; 32])
            .map_err(|e| e.to_string())?;
        Ok(to_hex_lower(&sig))
    }

    fn mldsa87_verify_hex(&self, data: &[u8], sig_hex: &str) -> bool {
        if sig_hex.len() != MLDSA87_SIG_HEX_LEN {
            return false;
        }
        let Ok(raw) = from_hex(sig_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; SIG_BYTES], _> = raw.try_into() else {
            return false;
        };
        ml_dsa_87::verify(&self.public_key, data, ATTESTATION_SIGNING_CTX, &sig_arr)
    }

    fn public_key_sha256(&self) -> String {
        self.pk_sha256.clone()
    }
}

/// Domain-agnostic attestation input emitted by any integrated host application.
#[derive(Debug, Clone)]
pub struct UniversalTelemetryInput {
    pub tenant_id: String,
    pub host_app_id: String,
    pub subsystem_id: String,
    pub timestamp_unix: u64,
    pub metrics: Value,
}

/// Cryptographically sealed, hash-chained attestation envelope accepted by the Edge Sink.
#[derive(Debug, Clone)]
pub struct UniversalAttestationEnvelope {
    pub schema: String,
    pub tenant_id: String,
    pub host_app_id: String,
    pub subsystem_id: String,
    pub node_id: String,
    pub prev_event_hash: String,
    pub event_hash: String,
    pub timestamp_unix: u64,
    pub payload_json: Value,
    pub mldsa87_sig_hex: String,
    pub pubkey_sha256: String,
}

fn req_str(v: &Value, k: &str) -> Result<String, String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing or invalid string field `{k}`"))
}

impl UniversalTelemetryInput {
    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let v = Value::parse(s)?;
        Ok(Self {
            tenant_id: req_str(&v, "tenant_id")?,
            host_app_id: req_str(&v, "host_app_id")?,
            subsystem_id: req_str(&v, "subsystem_id")?,
            timestamp_unix: v
                .get("timestamp_unix")
                .and_then(Value::as_u64)
                .ok_or("missing or invalid integer field `timestamp_unix`")?,
            metrics: v.get("metrics").cloned().ok_or("missing field `metrics`")?,
        })
    }
}

impl UniversalAttestationEnvelope {
    pub fn to_json_value(&self) -> Value {
        Value::object()
            .with("schema", self.schema.as_str())
            .with("tenant_id", self.tenant_id.as_str())
            .with("host_app_id", self.host_app_id.as_str())
            .with("subsystem_id", self.subsystem_id.as_str())
            .with("node_id", self.node_id.as_str())
            .with("prev_event_hash", self.prev_event_hash.as_str())
            .with("event_hash", self.event_hash.as_str())
            .with("timestamp_unix", self.timestamp_unix)
            .with("payload_json", self.payload_json.clone())
            .with("mldsa87_sig_hex", self.mldsa87_sig_hex.as_str())
            .with("pubkey_sha256", self.pubkey_sha256.as_str())
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_json_string()
    }

    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let v = Value::parse(s)?;
        Ok(Self {
            schema: req_str(&v, "schema")?,
            tenant_id: req_str(&v, "tenant_id")?,
            host_app_id: req_str(&v, "host_app_id")?,
            subsystem_id: req_str(&v, "subsystem_id")?,
            node_id: req_str(&v, "node_id")?,
            prev_event_hash: req_str(&v, "prev_event_hash")?,
            event_hash: req_str(&v, "event_hash")?,
            timestamp_unix: v
                .get("timestamp_unix")
                .and_then(Value::as_u64)
                .ok_or("missing or invalid integer field `timestamp_unix`")?,
            payload_json: v
                .get("payload_json")
                .cloned()
                .ok_or("missing field `payload_json`")?,
            mldsa87_sig_hex: req_str(&v, "mldsa87_sig_hex")?,
            pubkey_sha256: req_str(&v, "pubkey_sha256")?,
        })
    }
}

pub struct UniversalOrchestratorState<B: PqcSignerBackend> {
    pub last_event_hash: Mutex<String>,
    pub node_id: String,
    pub signer: B,
}

impl UniversalOrchestratorState<SsuoeCoreSigner> {
    pub fn with_core_seed(node_id: impl Into<String>, seed: &[u8; 32]) -> Self {
        Self {
            last_event_hash: Mutex::new("0".repeat(64)),
            node_id: node_id.into(),
            signer: SsuoeCoreSigner::from_seed(seed),
        }
    }
}

fn is_valid_slug(val: &str) -> bool {
    let bytes = val.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Decodes a 64-character hex string into a 32-byte FIPS 204 seed.
pub fn parse_seed_hex(seed_hex: &str) -> Result<[u8; 32], String> {
    let clean: String = seed_hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 {
        return Err(format!(
            "INVALID_SEED_HEX_LEN: expected 64 hex chars (32 bytes), got {}",
            clean.len()
        ));
    }
    let mut raw = from_hex(&clean).map_err(|e| format!("INVALID_SEED_HEX: {e}"))?;
    let seed: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "SEED_CONVERT_ERR".to_string())?;
    zeroize_slice(&mut raw);
    Ok(seed)
}

/// Pure safe Rust helper invoked by C-ABI and Android JNI bridges to derive the pinned PK SHA-256.
pub fn derive_pubkey_sha256_from_seed_hex(seed_hex: &str) -> Result<String, String> {
    let mut seed = parse_seed_hex(seed_hex)?;
    let signer = SsuoeCoreSigner::from_seed(&seed);
    zeroize_slice(&mut seed);
    Ok(signer.public_key_sha256())
}

fn mobile_chain_store() -> &'static Mutex<HashMap<String, String>> {
    static STORE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Escapes all non-ASCII scalar values to JSON `\uXXXX` (including UTF-16 surrogate pairs)
/// so JSON strings returned over JNI `NewStringUTF` are 100% pure 7-bit ASCII (strictly valid MUTF-8).
pub fn escape_json_to_ascii(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Pure safe Rust helper invoked by C-ABI and Android JNI mobile plugins.
/// Maintains monotonic per-node hash chaining in memory and zeroizes seed + secret key on exit.
pub fn seal_mobile_attestation_json(
    seed_hex: &str,
    node_id: &str,
    input_json: &str,
) -> Result<String, String> {
    if node_id.trim().is_empty() || node_id.len() > 128 {
        return Err("INVALID_NODE_ID".to_string());
    }
    let input = UniversalTelemetryInput::from_json_str(input_json)
        .map_err(|e| format!("INPUT_JSON_PARSE_ERR: {e}"))?;

    let mut seed = parse_seed_hex(seed_hex)?;
    let signer = SsuoeCoreSigner::from_seed(&seed);
    zeroize_slice(&mut seed);

    let chain_key = format!(
        "{}:{}:{}",
        signer.public_key_sha256(),
        node_id,
        input.host_app_id
    );

    let prev_hash = {
        let store = mobile_chain_store()
            .lock()
            .map_err(|_| "MOBILE_CHAIN_MUTEX_POISONED".to_string())?;
        store
            .get(&chain_key)
            .cloned()
            .unwrap_or_else(|| "0".repeat(64))
    };

    let state = UniversalOrchestratorState {
        last_event_hash: Mutex::new(prev_hash),
        node_id: node_id.to_string(),
        signer,
    };

    let envelope = seal_universal_attestation(input, &state)?;

    {
        let mut store = mobile_chain_store()
            .lock()
            .map_err(|_| "MOBILE_CHAIN_MUTEX_POISONED".to_string())?;
        store.insert(chain_key, envelope.event_hash.clone());
    }

    let raw_json = envelope.to_json_string();
    Ok(escape_json_to_ascii(&raw_json))
}

/// Core domain-neutral attestation sealer usable from Tauri v2, mobile bridges, or CLI daemons.
pub fn seal_universal_attestation<B: PqcSignerBackend>(
    input: UniversalTelemetryInput,
    state: &UniversalOrchestratorState<B>,
) -> Result<UniversalAttestationEnvelope, String> {
    if !is_valid_slug(&input.host_app_id) {
        return Err("INVALID_HOST_APP_ID: must be 2-64 lowercase alphanumeric, '-', or '_'".into());
    }
    if !is_valid_slug(&input.subsystem_id) {
        return Err(
            "INVALID_SUBSYSTEM_ID: must be 2-64 lowercase alphanumeric, '-', or '_'".into(),
        );
    }
    if input.tenant_id.trim().is_empty() {
        return Err("EMPTY_TENANT_ID".into());
    }

    let mut prev_guard = state
        .last_event_hash
        .lock()
        .map_err(|_| "LEDGER_MUTEX_POISONED".to_string())?;

    let canonical_payload = Value::object()
        .with("host_app_id", input.host_app_id.as_str())
        .with("subsystem_id", input.subsystem_id.as_str())
        .with("timestamp_unix", input.timestamp_unix)
        .with("prev_event_hash", prev_guard.as_str())
        .with("metrics", input.metrics.clone());

    let payload_bytes = canonical_payload.to_json_bytes();

    let header = AlignedFfiHeader::new(payload_bytes.len() as u64, input.timestamp_unix, 0);
    header.validate_abi_invariants()?;

    let event_hash = state.signer.sha256_hex(&payload_bytes);
    if event_hash.len() != 64 {
        return Err(format!("INVALID_SHA256_LEN: {}", event_hash.len()));
    }

    let mldsa87_sig_hex = state.signer.mldsa87_sign_hex(&payload_bytes)?;
    if mldsa87_sig_hex.len() != MLDSA87_SIG_HEX_LEN {
        return Err(format!(
            "INVALID_MLDSA87_SIG_LEN: expected {}, got {}",
            MLDSA87_SIG_HEX_LEN,
            mldsa87_sig_hex.len()
        ));
    }

    let envelope = UniversalAttestationEnvelope {
        schema: "ssuoe.v4.universal-attestation/1.0".to_string(),
        tenant_id: input.tenant_id,
        host_app_id: input.host_app_id,
        subsystem_id: input.subsystem_id,
        node_id: state.node_id.clone(),
        prev_event_hash: prev_guard.clone(),
        event_hash: event_hash.clone(),
        timestamp_unix: input.timestamp_unix,
        payload_json: canonical_payload,
        mldsa87_sig_hex,
        pubkey_sha256: state.signer.public_key_sha256(),
    };

    *prev_guard = event_hash;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_c_abi_8_byte_alignment_and_32_byte_size() {
        assert_eq!(align_of::<AlignedFfiHeader>(), 8);
        assert_eq!(size_of::<AlignedFfiHeader>(), 32);
        let hdr = AlignedFfiHeader::new(256, 1_764_358_000, 0);
        assert!(hdr.validate_abi_invariants().is_ok());
    }

    #[test]
    fn production_mldsa87_seals_chains_and_verifies_multi_host_attestations() {
        let state = UniversalOrchestratorState::with_core_seed("universal-node-01", &[0x5au8; 32]);

        let first = seal_universal_attestation(
            UniversalTelemetryInput {
                tenant_id: "tenant-alpha".into(),
                host_app_id: "host-platform-a".into(),
                subsystem_id: "telemetry-core".into(),
                timestamp_unix: 1_764_358_001,
                metrics: Value::object()
                    .with("cpu_load", 0.42f64)
                    .with("status", "nominal"),
            },
            &state,
        )
        .expect("first attestation must succeed");

        let second = seal_universal_attestation(
            UniversalTelemetryInput {
                tenant_id: "tenant-alpha".into(),
                host_app_id: "host-platform-b".into(),
                subsystem_id: "audit-relay".into(),
                timestamp_unix: 1_764_358_002,
                metrics: Value::object().with("queue_depth", 0u64),
            },
            &state,
        )
        .expect("second attestation must succeed");

        assert_eq!(first.prev_event_hash, "0".repeat(64));
        assert_eq!(second.prev_event_hash, first.event_hash);
        assert_eq!(second.mldsa87_sig_hex.len(), MLDSA87_SIG_HEX_LEN);

        assert!(state.signer.verify_envelope(&first));
        assert!(state.signer.verify_envelope(&second));

        let mut tampered = second.clone();
        tampered.payload_json["metrics"]["queue_depth"] = Value::from(999u64);
        assert!(!state.signer.verify_envelope(&tampered));
    }

    #[test]
    fn mobile_helper_chains_hashes_and_escapes_non_ascii_to_mutf8_safe_json() {
        let seed_hex = "42".repeat(32);
        let pk_sha = derive_pubkey_sha256_from_seed_hex(&seed_hex).expect("pk sha must succeed");
        assert_eq!(pk_sha.len(), 64);

        let input1 = Value::object()
            .with("tenant_id", "tenant-mobile")
            .with("host_app_id", "mobile-host-unit")
            .with("subsystem_id", "secure-enclave")
            .with("timestamp_unix", 1_764_358_100u64)
            .with(
                "metrics",
                Value::object().with("label", "ok-\u{2713}-\u{1F512}"),
            )
            .to_json_string();

        let env1_json = seal_mobile_attestation_json(&seed_hex, "mobile-test-01", &input1)
            .expect("mobile seal 1 must succeed");
        assert!(env1_json.is_ascii());
        let env1: UniversalAttestationEnvelope =
            UniversalAttestationEnvelope::from_json_str(&env1_json).unwrap();
        assert_eq!(env1.pubkey_sha256, pk_sha);
        assert_eq!(env1.mldsa87_sig_hex.len(), MLDSA87_SIG_HEX_LEN);

        let input2 = Value::object()
            .with("tenant_id", "tenant-mobile")
            .with("host_app_id", "mobile-host-unit")
            .with("subsystem_id", "secure-enclave")
            .with("timestamp_unix", 1_764_358_101u64)
            .with("metrics", Value::object().with("seq", 2u64))
            .to_json_string();

        let env2_json = seal_mobile_attestation_json(&seed_hex, "mobile-test-01", &input2)
            .expect("mobile seal 2 must succeed");
        let env2: UniversalAttestationEnvelope =
            UniversalAttestationEnvelope::from_json_str(&env2_json).unwrap();
        assert_eq!(env2.prev_event_hash, env1.event_hash);
    }

    #[test]
    fn rejects_invalid_host_app_slug() {
        let state = UniversalOrchestratorState::with_core_seed("universal-node-01", &[0x3cu8; 32]);
        let err = seal_universal_attestation(
            UniversalTelemetryInput {
                tenant_id: "tenant-alpha".into(),
                host_app_id: "INVALID SPACE!".into(),
                subsystem_id: "core".into(),
                timestamp_unix: 1_764_358_003,
                metrics: Value::object(),
            },
            &state,
        );
        assert!(err.is_err());
    }
}
