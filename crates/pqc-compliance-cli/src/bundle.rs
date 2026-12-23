//! SSUOE v4.0 Compliance Bundle Schema, Hash-Chained Ledger Auditor, and ML-DSA-87 Sealer/Verifier.

use ssuoe_core::ct::{ct_eq, from_hex, to_hex_lower};
use ssuoe_core::ml_dsa_87::{self, PK_BYTES, SIG_BYTES, SK_BYTES};
use ssuoe_core::sha256::sha256_hex;

use crate::json::{escape_json_string, parse_json, JsonValue};
use crate::var_engine::{compute_deterministic_var, VarParams, VarResult};

pub const BUNDLE_SCHEMA: &str = "ssuoe.v4.compliance-bundle/1.0";
pub const PQC_ALGORITHM: &str = "NIST-FIPS-204-ML-DSA-87";
pub const SIGNING_CONTEXT_STR: &str = "ssuoe.v4.compliance-bundle";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp_utc: String,
    pub host_app_id: String,
    pub subsystem_id: String,
    pub prev_hash: String,
    pub payload_sha256: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceBundle {
    pub schema: String,
    pub period: String,
    pub generated_utc: String,
    pub pqc_algorithm: String,
    pub signing_context: String,
    pub pubkey_sha256: String,
    pub public_key_hex: String,
    pub ledger_tip_hash: String,
    pub ledger_entries: Vec<LedgerEntry>,
    pub var_params: VarParams,
    pub var_result: VarResult,
    pub canonical_payload_sha256: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct VerificationSummary {
    pub period: String,
    pub ledger_entries_verified: usize,
    pub ledger_tip_hash: String,
    pub pubkey_sha256: String,
    pub var_99_cents: u64,
    pub cvar_99_cents: u64,
}

pub fn compute_ledger_event_hash(
    seq: u64,
    timestamp_utc: &str,
    host_app_id: &str,
    subsystem_id: &str,
    prev_hash: &str,
    payload_sha256: &str,
) -> String {
    let preimage = format!(
        "{seq}|{timestamp_utc}|{host_app_id}|{subsystem_id}|{prev_hash}|{payload_sha256}"
    );
    sha256_hex(preimage.as_bytes())
}

pub fn build_default_ledger(period: &str, generated_utc: &str) -> Vec<LedgerEntry> {
    let genesis_prev = "0".repeat(64);
    let p1 = sha256_hex(format!("ssuoe-v4-checkpoint-open:{period}").as_bytes());
    let h1 = compute_ledger_event_hash(
        1,
        generated_utc,
        "ssuoe-core",
        "compliance-archiver",
        &genesis_prev,
        &p1,
    );

    let p2 = sha256_hex(format!("ssuoe-v4-checkpoint-seal:{period}").as_bytes());
    let h2 = compute_ledger_event_hash(
        2,
        generated_utc,
        "ssuoe-core",
        "worm-governance",
        &h1,
        &p2,
    );

    vec![
        LedgerEntry {
            seq: 1,
            timestamp_utc: generated_utc.to_string(),
            host_app_id: "ssuoe-core".to_string(),
            subsystem_id: "compliance-archiver".to_string(),
            prev_hash: genesis_prev,
            payload_sha256: p1,
            event_hash: h1,
        },
        LedgerEntry {
            seq: 2,
            timestamp_utc: generated_utc.to_string(),
            host_app_id: "ssuoe-core".to_string(),
            subsystem_id: "worm-governance".to_string(),
            prev_hash: String::new(), // populated immediately below
            payload_sha256: p2,
            event_hash: h2,
        },
    ]
    .into_iter()
    .scan("0".repeat(64), |prev, mut entry| {
        entry.prev_hash = prev.clone();
        *prev = entry.event_hash.clone();
        Some(entry)
    })
    .collect()
}

pub fn render_audit_jsonl(entries: &[LedgerEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{{\"seq\":{},\"timestamp_utc\":{},\"host_app_id\":{},\"subsystem_id\":{},\"prev_hash\":{},\"payload_sha256\":{},\"event_hash\":{}}}\n",
            e.seq,
            escape_json_string(&e.timestamp_utc),
            escape_json_string(&e.host_app_id),
            escape_json_string(&e.subsystem_id),
            escape_json_string(&e.prev_hash),
            escape_json_string(&e.payload_sha256),
            escape_json_string(&e.event_hash),
        ));
    }
    out
}

pub fn parse_audit_jsonl(content: &str) -> Result<Vec<LedgerEntry>, String> {
    let mut out = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val = parse_json(line).map_err(|e| format!("AUDIT_JSONL_LINE_{}: {e}", idx + 1))?;
        out.push(parse_ledger_entry(&val)?);
    }
    if out.is_empty() {
        return Err("AUDIT_JSONL_EMPTY".to_string());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn canonical_unsigned_payload(
    schema: &str,
    period: &str,
    generated_utc: &str,
    pqc_algorithm: &str,
    signing_context: &str,
    pubkey_sha256: &str,
    public_key_hex: &str,
    ledger_tip_hash: &str,
    ledger_entries: &[LedgerEntry],
    var_params: &VarParams,
    var_result: &VarResult,
) -> String {
    let mut entries_json = String::from("[");
    for (i, e) in ledger_entries.iter().enumerate() {
        if i > 0 {
            entries_json.push(',');
        }
        entries_json.push_str(&format!(
            "{{\"seq\":{},\"timestamp_utc\":{},\"host_app_id\":{},\"subsystem_id\":{},\"prev_hash\":{},\"payload_sha256\":{},\"event_hash\":{}}}",
            e.seq,
            escape_json_string(&e.timestamp_utc),
            escape_json_string(&e.host_app_id),
            escape_json_string(&e.subsystem_id),
            escape_json_string(&e.prev_hash),
            escape_json_string(&e.payload_sha256),
            escape_json_string(&e.event_hash),
        ));
    }
    entries_json.push(']');

    format!(
        "{{\"schema\":{},\"period\":{},\"generated_utc\":{},\"pqc_algorithm\":{},\"signing_context\":{},\"pubkey_sha256\":{},\"public_key_hex\":{},\"ledger_tip_hash\":{},\"ledger_entries\":{},\"monte_carlo_var\":{{\"seed_hex\":{},\"simulations\":{},\"confidence_bps\":{},\"exposure_cents\":{},\"volatility_bps\":{},\"var_99_cents\":{},\"cvar_99_cents\":{}}}}}",
        escape_json_string(schema),
        escape_json_string(period),
        escape_json_string(generated_utc),
        escape_json_string(pqc_algorithm),
        escape_json_string(signing_context),
        escape_json_string(pubkey_sha256),
        escape_json_string(public_key_hex),
        escape_json_string(ledger_tip_hash),
        entries_json,
        escape_json_string(&var_params.seed_hex),
        var_params.simulations,
        var_params.confidence_bps,
        var_params.exposure_cents,
        var_params.volatility_bps,
        var_result.var_99_cents,
        var_result.cvar_99_cents,
    )
}

pub fn create_signed_bundle(
    period: &str,
    generated_utc: &str,
    ledger_entries: Vec<LedgerEntry>,
    var_params: VarParams,
    pk: &[u8; PK_BYTES],
    sk: &[u8; SK_BYTES],
) -> Result<(ComplianceBundle, [u8; SIG_BYTES]), String> {
    if ledger_entries.is_empty() {
        return Err("LEDGER_ENTRIES_EMPTY".to_string());
    }
    verify_ledger_chain(&ledger_entries)?;

    let var_result = compute_deterministic_var(&var_params)?;
    let pubkey_sha256 = sha256_hex(pk);
    let public_key_hex = to_hex_lower(pk);
    let ledger_tip_hash = ledger_entries
        .last()
        .map(|e| e.event_hash.clone())
        .ok_or("LEDGER_ENTRIES_EMPTY")?;

    let unsigned = canonical_unsigned_payload(
        BUNDLE_SCHEMA,
        period,
        generated_utc,
        PQC_ALGORITHM,
        SIGNING_CONTEXT_STR,
        &pubkey_sha256,
        &public_key_hex,
        &ledger_tip_hash,
        &ledger_entries,
        &var_params,
        &var_result,
    );
    let canonical_payload_sha256 = sha256_hex(unsigned.as_bytes());

    let sig_bytes = ml_dsa_87::sign(sk, unsigned.as_bytes(), SIGNING_CONTEXT_STR.as_bytes(), &[0u8; 32])
        .map_err(|e| format!("MLDSA87_SIGN_ERR: {e}"))?;

    // Self-verify before emitting to guarantee keypair consistency
    if !ml_dsa_87::verify(pk, unsigned.as_bytes(), SIGNING_CONTEXT_STR.as_bytes(), &sig_bytes) {
        return Err("MLDSA87_SELF_VERIFY_FAILED: secret key does not match public key".to_string());
    }

    let bundle = ComplianceBundle {
        schema: BUNDLE_SCHEMA.to_string(),
        period: period.to_string(),
        generated_utc: generated_utc.to_string(),
        pqc_algorithm: PQC_ALGORITHM.to_string(),
        signing_context: SIGNING_CONTEXT_STR.to_string(),
        pubkey_sha256,
        public_key_hex,
        ledger_tip_hash,
        ledger_entries,
        var_params,
        var_result,
        canonical_payload_sha256,
        signature: to_hex_lower(&sig_bytes),
    };

    Ok((bundle, sig_bytes))
}

impl ComplianceBundle {
    pub fn to_json_string(&self) -> String {
        let unsigned = canonical_unsigned_payload(
            &self.schema,
            &self.period,
            &self.generated_utc,
            &self.pqc_algorithm,
            &self.signing_context,
            &self.pubkey_sha256,
            &self.public_key_hex,
            &self.ledger_tip_hash,
            &self.ledger_entries,
            &self.var_params,
            &self.var_result,
        );
        let prefix = &unsigned[..unsigned.len() - 1];
        format!(
            "{prefix},\"canonical_payload_sha256\":{},\"signature\":{}}}\n",
            escape_json_string(&self.canonical_payload_sha256),
            escape_json_string(&self.signature),
        )
    }
}

fn req_str<'a>(obj: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("MISSING_OR_INVALID_STRING_FIELD: {key}"))
}

fn req_u64(obj: &JsonValue, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| format!("MISSING_OR_INVALID_U64_FIELD: {key}"))
}

fn parse_ledger_entry(val: &JsonValue) -> Result<LedgerEntry, String> {
    Ok(LedgerEntry {
        seq: req_u64(val, "seq")?,
        timestamp_utc: req_str(val, "timestamp_utc")?.to_string(),
        host_app_id: req_str(val, "host_app_id")?.to_string(),
        subsystem_id: req_str(val, "subsystem_id")?.to_string(),
        prev_hash: req_str(val, "prev_hash")?.to_string(),
        payload_sha256: req_str(val, "payload_sha256")?.to_string(),
        event_hash: req_str(val, "event_hash")?.to_string(),
    })
}

fn verify_ledger_chain(entries: &[LedgerEntry]) -> Result<(), String> {
    if entries.is_empty() {
        return Err("LEDGER_EMPTY".to_string());
    }
    let mut expected_prev = "0".repeat(64);
    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx + 1) as u64;
        if e.seq != expected_seq {
            return Err(format!(
                "LEDGER_SEQ_MISMATCH: expected {expected_seq}, got {}",
                e.seq
            ));
        }
        if e.prev_hash != expected_prev {
            return Err(format!("LEDGER_PREV_HASH_BROKEN at seq {}", e.seq));
        }
        let recomputed = compute_ledger_event_hash(
            e.seq,
            &e.timestamp_utc,
            &e.host_app_id,
            &e.subsystem_id,
            &e.prev_hash,
            &e.payload_sha256,
        );
        if recomputed != e.event_hash {
            return Err(format!(
                "LEDGER_EVENT_HASH_MISMATCH at seq {}: expected {recomputed}, got {}",
                e.seq, e.event_hash
            ));
        }
        expected_prev = e.event_hash.clone();
    }
    Ok(())
}

/// Full offline cryptographic audit: schema, public key pin, hash-chained ledger,
/// Monte Carlo 99% VaR/CVaR recomputation, canonical digest, and FIPS 204 ML-DSA-87 signature.
pub fn verify_bundle_json(
    raw_json: &str,
    pinned_pk: Option<&[u8; PK_BYTES]>,
) -> Result<VerificationSummary, String> {
    let root = parse_json(raw_json)?;

    let schema = req_str(&root, "schema")?;
    if schema != BUNDLE_SCHEMA {
        return Err(format!("UNSUPPORTED_SCHEMA: {schema}"));
    }
    let period = req_str(&root, "period")?;
    let generated_utc = req_str(&root, "generated_utc")?;
    let pqc_algorithm = req_str(&root, "pqc_algorithm")?;
    if pqc_algorithm != PQC_ALGORITHM {
        return Err(format!("UNSUPPORTED_PQC_ALGORITHM: {pqc_algorithm}"));
    }
    let signing_context = req_str(&root, "signing_context")?;
    if signing_context != SIGNING_CONTEXT_STR {
        return Err(format!("UNEXPECTED_SIGNING_CONTEXT: {signing_context}"));
    }

    let pubkey_sha256 = req_str(&root, "pubkey_sha256")?;
    let public_key_hex = req_str(&root, "public_key_hex")?;
    let pk_vec = from_hex(public_key_hex).map_err(|e| format!("PUBKEY_HEX_ERR: {e}"))?;
    let pk_arr: [u8; PK_BYTES] = pk_vec
        .try_into()
        .map_err(|_| format!("PUBKEY_SIZE_INVALID: expected {PK_BYTES} bytes"))?;

    if sha256_hex(&pk_arr) != pubkey_sha256 {
        return Err("PUBKEY_SHA256_MISMATCH".to_string());
    }
    if let Some(expected_pk) = pinned_pk {
        if !ct_eq(&pk_arr, expected_pk) {
            return Err("PINNED_PUBKEY_MISMATCH".to_string());
        }
    }

    // Ledger chain verification
    let entries_val = root
        .get("ledger_entries")
        .and_then(JsonValue::as_array)
        .ok_or("MISSING_LEDGER_ENTRIES")?;
    let mut entries = Vec::with_capacity(entries_val.len());
    for item in entries_val {
        entries.push(parse_ledger_entry(item)?);
    }
    verify_ledger_chain(&entries)?;

    let ledger_tip_hash = req_str(&root, "ledger_tip_hash")?;
    let actual_tip = entries.last().map(|e| e.event_hash.as_str()).unwrap_or("");
    if ledger_tip_hash != actual_tip {
        return Err("LEDGER_TIP_HASH_MISMATCH".to_string());
    }

    // Monte Carlo VaR deterministic recomputation
    let var_obj = root.get("monte_carlo_var").ok_or("MISSING_MONTE_CARLO_VAR")?;
    let var_params = VarParams {
        seed_hex: req_str(var_obj, "seed_hex")?.to_string(),
        simulations: req_u64(var_obj, "simulations")? as u32,
        confidence_bps: req_u64(var_obj, "confidence_bps")? as u32,
        exposure_cents: req_u64(var_obj, "exposure_cents")?,
        volatility_bps: req_u64(var_obj, "volatility_bps")? as u32,
    };
    let claimed_var = req_u64(var_obj, "var_99_cents")?;
    let claimed_cvar = req_u64(var_obj, "cvar_99_cents")?;
    let recomputed_var = compute_deterministic_var(&var_params)?;
    if claimed_var != recomputed_var.var_99_cents || claimed_cvar != recomputed_var.cvar_99_cents {
        return Err(format!(
            "MONTE_CARLO_VAR_MISMATCH: claimed ({claimed_var}, {claimed_cvar}) != computed ({}, {})",
            recomputed_var.var_99_cents, recomputed_var.cvar_99_cents
        ));
    }

    // Canonical payload digest verification
    let unsigned = canonical_unsigned_payload(
        schema,
        period,
        generated_utc,
        pqc_algorithm,
        signing_context,
        pubkey_sha256,
        public_key_hex,
        ledger_tip_hash,
        &entries,
        &var_params,
        &recomputed_var,
    );
    let claimed_payload_sha = req_str(&root, "canonical_payload_sha256")?;
    let actual_payload_sha = sha256_hex(unsigned.as_bytes());
    if claimed_payload_sha != actual_payload_sha {
        return Err("CANONICAL_PAYLOAD_SHA256_MISMATCH".to_string());
    }

    // NIST FIPS 204 ML-DSA-87 lattice signature verification
    let sig_hex = req_str(&root, "signature")?;
    let sig_vec = from_hex(sig_hex).map_err(|e| format!("SIGNATURE_HEX_ERR: {e}"))?;
    let sig_arr: [u8; SIG_BYTES] = sig_vec
        .try_into()
        .map_err(|_| format!("SIGNATURE_SIZE_INVALID: expected {SIG_BYTES} bytes"))?;

    if !ml_dsa_87::verify(
        &pk_arr,
        unsigned.as_bytes(),
        SIGNING_CONTEXT_STR.as_bytes(),
        &sig_arr,
    ) {
        return Err("MLDSA87_SIGNATURE_INVALID".to_string());
    }

    Ok(VerificationSummary {
        period: period.to_string(),
        ledger_entries_verified: entries.len(),
        ledger_tip_hash: ledger_tip_hash.to_string(),
        pubkey_sha256: pubkey_sha256.to_string(),
        var_99_cents: recomputed_var.var_99_cents,
        cvar_99_cents: recomputed_var.cvar_99_cents,
    })
}
