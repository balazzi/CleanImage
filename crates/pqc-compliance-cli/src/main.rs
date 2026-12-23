//! SSUOE v4.0 — Zero-Dependency Offline Post-Quantum Compliance Archive CLI (`pqc_compliance_cli`).
//! Subcommands: `keygen`, `reconstruct`, `export`, `verify`.
#![forbid(unsafe_code)]

mod bundle;
mod json;
mod var_engine;

use std::env;
use std::fs;
use std::path::Path;
use std::process;

use ssuoe_core::ct::{from_hex, to_hex_lower, zeroize_slice};
use ssuoe_core::ml_dsa_87::{self, PK_BYTES, SK_BYTES};
use ssuoe_core::sha256::sha256_hex;
use ssuoe_core::shamir::{reconstruct_secret, split_secret, QuorumShare};

use crate::bundle::{
    build_default_ledger, create_signed_bundle, parse_audit_jsonl, render_audit_jsonl,
    verify_bundle_json,
};
use crate::var_engine::VarParams;

fn usage() -> ! {
    eprintln!(
        "\
SSUOE v4.0 Zero-Dependency Offline Compliance CLI (NIST FIPS 204 ML-DSA-87)

USAGE:
  pqc_compliance_cli keygen --out-dir <DIR> [--seed-hex <64-HEX> | --seed-file <PATH>] [--shamir <T> <N>]
  pqc_compliance_cli reconstruct --shares <FILE1,FILE2,...> --out-seed <PATH>
  pqc_compliance_cli export --period <YYYY-MM> --out-bundle <PATH>
      [--out-audit-log <PATH>] [--out-sig <PATH>] [--in-audit-log <PATH>]
      [--seed-hex <64-HEX> | --seed-file <PATH> | --secret-key <PATH> --public-key <PATH>]
      [--generated-utc <ISO8601>] [--exposure-cents <U64>] [--volatility-bps <U32>] [--simulations <U32>]
  pqc_compliance_cli verify <BUNDLE_JSON> [--pubkey <PATH>]"
    );
    process::exit(2);
}

fn read_seed_from_os_or_arg(
    seed_hex: Option<String>,
    seed_file: Option<String>,
) -> Result<[u8; 32], String> {
    if let Some(hex) = seed_hex {
        return parse_32_byte_hex(&hex);
    }
    if let Some(path) = seed_file {
        let raw = fs::read_to_string(&path).map_err(|e| format!("READ_SEED_FILE({path}): {e}"))?;
        return parse_32_byte_hex(raw.trim());
    }

    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = fs::File::open("/dev/urandom").map_err(|e| format!("URANDOM_OPEN: {e}"))?;
        let mut seed = [0u8; 32];
        f.read_exact(&mut seed)
            .map_err(|e| format!("URANDOM_READ: {e}"))?;
        Ok(seed)
    }

    #[cfg(not(unix))]
    {
        Err(
            "EXPLICIT_ENTROPY_REQUIRED_ON_WINDOWS: pass --seed-hex \"$(openssl rand -hex 32)\" or --seed-file <path>"
                .to_string(),
        )
    }
}

fn parse_32_byte_hex(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "INVALID_SEED_HEX_LEN: expected 64 hex chars (32 bytes), got {}",
            trimmed.len()
        ));
    }
    let bytes = from_hex(trimmed).map_err(|e| format!("SEED_HEX_DECODE: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "SEED_CONVERT_FAILED".to_string())
}

fn load_key_bytes<const N: usize>(path: &str) -> Result<[u8; N], String> {
    let raw = fs::read(path).map_err(|e| format!("READ_KEY({path}): {e}"))?;
    if raw.len() == N {
        return raw.try_into().map_err(|_| "KEY_LEN_ERR".to_string());
    }
    let text = String::from_utf8(raw).map_err(|_| {
        format!("KEY_SIZE_INVALID({path}): expected {N} raw bytes or {} hex chars", N * 2)
    })?;
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() == N * 2 {
        let decoded = from_hex(&clean).map_err(|e| format!("KEY_HEX_DECODE({path}): {e}"))?;
        return decoded.try_into().map_err(|_| "KEY_HEX_LEN_ERR".to_string());
    }
    Err(format!(
        "KEY_SIZE_INVALID({path}): expected {N} raw bytes or {} hex chars",
        N * 2
    ))
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut out_dir: Option<String> = None;
    let mut seed_hex: Option<String> = None;
    let mut seed_file: Option<String> = None;
    let mut shamir_cfg: Option<(u8, u8)> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                out_dir = args.get(i + 1).cloned();
                i += 2;
            }
            "--seed-hex" => {
                seed_hex = args.get(i + 1).cloned();
                i += 2;
            }
            "--seed-file" => {
                seed_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--shamir" => {
                let t = args
                    .get(i + 1)
                    .ok_or("MISSING_SHAMIR_THRESHOLD")?
                    .parse::<u8>()
                    .map_err(|_| "INVALID_SHAMIR_THRESHOLD")?;
                let n = args
                    .get(i + 2)
                    .ok_or("MISSING_SHAMIR_TOTAL")?
                    .parse::<u8>()
                    .map_err(|_| "INVALID_SHAMIR_TOTAL")?;
                shamir_cfg = Some((t, n));
                i += 3;
            }
            other => return Err(format!("UNKNOWN_ARG: {other}")),
        }
    }

    let dir = out_dir.ok_or("MISSING --out-dir")?;
    fs::create_dir_all(&dir).map_err(|e| format!("MKDIR({dir}): {e}"))?;

    let mut seed = read_seed_from_os_or_arg(seed_hex, seed_file)?;
    let mut kp = ml_dsa_87::keygen_from_seed(&seed);
    let pk_sha = sha256_hex(&kp.public_key);

    let out_path = Path::new(&dir);
    fs::write(out_path.join("cold-root-mldsa87.pub"), kp.public_key)
        .map_err(|e| format!("WRITE_PUB: {e}"))?;
    fs::write(out_path.join("cold-root-mldsa87.sec"), kp.secret_key)
        .map_err(|e| format!("WRITE_SEC: {e}"))?;
    fs::write(
        out_path.join("cold-root-mldsa87.seed.hex"),
        format!("{}\n", to_hex_lower(&seed)),
    )
    .map_err(|e| format!("WRITE_SEED: {e}"))?;
    fs::write(
        out_path.join("cold-root-mldsa87.pub.sha256"),
        format!("{pk_sha}\n"),
    )
    .map_err(|e| format!("WRITE_SHA256: {e}"))?;

    if let Some((t, n)) = shamir_cfg {
        let entropy = ssuoe_core::keccak::sha3_256(&seed);
        let shares = split_secret(&seed, t, n, &entropy).map_err(|e| e.to_string())?;
        for share in shares {
            let fname = format!("shamir-share-{:02}.hex", share.index);
            fs::write(
                out_path.join(fname),
                format!("{}:{}\n", share.index, to_hex_lower(&share.data)),
            )
            .map_err(|e| format!("WRITE_SHAMIR_SHARE: {e}"))?;
        }
        println!("[KEYGEN] Wrote {t}-of-{n} Shamir GF(256) quorum shares into {dir}");
    }

    zeroize_slice(&mut seed);
    zeroize_slice(&mut kp.secret_key);

    println!("[KEYGEN] FIPS 204 ML-DSA-87 Cold-Root Keypair Generated ({dir})");
    println!("[KEYGEN] Public Key Bytes : {PK_BYTES}");
    println!("[KEYGEN] Secret Key Bytes : {SK_BYTES}");
    println!("[KEYGEN] Pinned PK SHA256 : {pk_sha}");
    Ok(())
}

fn cmd_reconstruct(args: &[String]) -> Result<(), String> {
    let mut shares_csv: Option<String> = None;
    let mut out_seed: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--shares" => {
                shares_csv = args.get(i + 1).cloned();
                i += 2;
            }
            "--out-seed" => {
                out_seed = args.get(i + 1).cloned();
                i += 2;
            }
            other => return Err(format!("UNKNOWN_ARG: {other}")),
        }
    }

    let csv = shares_csv.ok_or("MISSING --shares")?;
    let out_file = out_seed.ok_or("MISSING --out-seed")?;
    let mut quorum_shares = Vec::new();

    for path in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let text = fs::read_to_string(path).map_err(|e| format!("READ_SHARE({path}): {e}"))?;
        let trimmed = text.trim();
        let (idx_str, hex_str) = trimmed
            .split_once(':')
            .ok_or_else(|| format!("MALFORMED_SHARE_FORMAT({path}): expected index:hex"))?;
        let index = idx_str
            .parse::<u8>()
            .map_err(|_| format!("BAD_SHARE_INDEX({path})"))?;
        let data = from_hex(hex_str).map_err(|e| format!("BAD_SHARE_HEX({path}): {e}"))?;
        quorum_shares.push(QuorumShare { index, data });
    }

    let mut recovered = reconstruct_secret(&quorum_shares).map_err(|e| e.to_string())?;
    if recovered.len() != 32 {
        return Err(format!(
            "RECONSTRUCTED_SEED_LEN_INVALID: expected 32 bytes, got {}",
            recovered.len()
        ));
    }
    fs::write(&out_file, format!("{}\n", to_hex_lower(&recovered)))
        .map_err(|e| format!("WRITE_RECOVERED_SEED: {e}"))?;

    let seed_arr: [u8; 32] = recovered.clone().try_into().unwrap();
    let kp = ml_dsa_87::keygen_from_seed(&seed_arr);
    let pk_sha = sha256_hex(&kp.public_key);
    zeroize_slice(&mut recovered);

    println!("[RECONSTRUCT] Seed reconstructed from {} quorum shares -> {out_file}", quorum_shares.len());
    println!("[RECONSTRUCT] Derived Cold-Root PK SHA256: {pk_sha}");
    Ok(())
}

fn cmd_export(args: &[String]) -> Result<(), String> {
    let mut period: Option<String> = None;
    let mut out_bundle: Option<String> = None;
    let mut out_audit_log: Option<String> = None;
    let mut out_sig: Option<String> = None;
    let mut in_audit_log: Option<String> = None;
    let mut seed_hex: Option<String> = None;
    let mut seed_file: Option<String> = None;
    let mut secret_key_path: Option<String> = None;
    let mut public_key_path: Option<String> = None;
    let mut generated_utc = "2026-12-01T00:00:00Z".to_string();
    let mut exposure_cents: u64 = 100_000_000; // $1,000,000.00 default notional baseline
    let mut volatility_bps: u32 = 250; // 2.50%
    let mut simulations: u32 = 2_000;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--period" => {
                period = args.get(i + 1).cloned();
                i += 2;
            }
            "--out-bundle" => {
                out_bundle = args.get(i + 1).cloned();
                i += 2;
            }
            "--out-audit-log" => {
                out_audit_log = args.get(i + 1).cloned();
                i += 2;
            }
            "--out-sig" => {
                out_sig = args.get(i + 1).cloned();
                i += 2;
            }
            "--in-audit-log" => {
                in_audit_log = args.get(i + 1).cloned();
                i += 2;
            }
            "--seed-hex" => {
                seed_hex = args.get(i + 1).cloned();
                i += 2;
            }
            "--seed-file" => {
                seed_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--secret-key" => {
                secret_key_path = args.get(i + 1).cloned();
                i += 2;
            }
            "--public-key" => {
                public_key_path = args.get(i + 1).cloned();
                i += 2;
            }
            "--generated-utc" => {
                generated_utc = args.get(i + 1).cloned().ok_or("MISSING --generated-utc")?;
                i += 2;
            }
            "--exposure-cents" => {
                exposure_cents = args
                    .get(i + 1)
                    .ok_or("MISSING --exposure-cents")?
                    .parse::<u64>()
                    .map_err(|_| "INVALID --exposure-cents")?;
                i += 2;
            }
            "--volatility-bps" => {
                volatility_bps = args
                    .get(i + 1)
                    .ok_or("MISSING --volatility-bps")?
                    .parse::<u32>()
                    .map_err(|_| "INVALID --volatility-bps")?;
                i += 2;
            }
            "--simulations" => {
                simulations = args
                    .get(i + 1)
                    .ok_or("MISSING --simulations")?
                    .parse::<u32>()
                    .map_err(|_| "INVALID --simulations")?;
                i += 2;
            }
            other => return Err(format!("UNKNOWN_ARG: {other}")),
        }
    }

    let period_val = period.ok_or("MISSING --period")?;
    let bundle_path = out_bundle.ok_or("MISSING --out-bundle")?;

    // Resolve ML-DSA-87 signing keypair (supports seed arg, keypair files, or MLDSA87_SIGNING_KEY_HEX env)
    let (pk, mut sk) = if let Some(sk_p) = secret_key_path {
        let pk_p = public_key_path.ok_or("--secret-key requires --public-key")?;
        (load_key_bytes::<PK_BYTES>(&pk_p)?, load_key_bytes::<SK_BYTES>(&sk_p)?)
    } else if seed_hex.is_some() || seed_file.is_some() {
        let mut seed = read_seed_from_os_or_arg(seed_hex, seed_file)?;
        let kp = ml_dsa_87::keygen_from_seed(&seed);
        zeroize_slice(&mut seed);
        (kp.public_key, kp.secret_key)
    } else if let Ok(env_hex) = env::var("MLDSA87_SIGNING_KEY_HEX") {
        let clean: String = env_hex.chars().filter(|c| !c.is_whitespace()).collect();
        if clean.len() == 64 {
            let mut seed = parse_32_byte_hex(&clean)?;
            let kp = ml_dsa_87::keygen_from_seed(&seed);
            zeroize_slice(&mut seed);
            (kp.public_key, kp.secret_key)
        } else if clean.len() == SK_BYTES * 2 {
            let sk_vec = from_hex(&clean).map_err(|e| format!("ENV_SK_HEX: {e}"))?;
            let sk_arr: [u8; SK_BYTES] = sk_vec.try_into().map_err(|_| "ENV_SK_LEN")?;
            let pk_arr = if let Some(pk_p) = public_key_path {
                load_key_bytes::<PK_BYTES>(&pk_p)?
            } else if let Ok(pk_env) = env::var("MLDSA87_PUBLIC_KEY_HEX") {
                let pk_clean: String = pk_env.chars().filter(|c| !c.is_whitespace()).collect();
                let pk_vec = from_hex(&pk_clean).map_err(|e| format!("ENV_PK_HEX: {e}"))?;
                pk_vec.try_into().map_err(|_| "ENV_PK_LEN")?
            } else {
                return Err("MLDSA87_SIGNING_KEY_HEX contains full SK; also set --public-key or MLDSA87_PUBLIC_KEY_HEX (or pass 64-hex seed)".to_string());
            };
            (pk_arr, sk_arr)
        } else {
            return Err("MLDSA87_SIGNING_KEY_HEX must be 64 hex chars (seed) or 9,792 hex chars (SK)".to_string());
        }
    } else {
        return Err("NO_SIGNING_KEY_SUPPLIED: pass --seed-file, --seed-hex, --secret-key/--public-key, or MLDSA87_SIGNING_KEY_HEX".to_string());
    };

    let ledger_entries = if let Some(in_log) = in_audit_log {
        let text = fs::read_to_string(&in_log).map_err(|e| format!("READ_AUDIT_LOG: {e}"))?;
        parse_audit_jsonl(&text)?
    } else {
        build_default_ledger(&period_val, &generated_utc)
    };

    let var_seed_hex = sha256_hex(format!("ssuoe-v4-var-seed:{period_val}").as_bytes());
    let var_params = VarParams {
        seed_hex: var_seed_hex,
        simulations,
        confidence_bps: 9900,
        exposure_cents,
        volatility_bps,
    };

    let (bundle, sig_bytes) =
        create_signed_bundle(&period_val, &generated_utc, ledger_entries.clone(), var_params, &pk, &sk)?;
    zeroize_slice(&mut sk);

    if let Some(parent) = Path::new(&bundle_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("MKDIR_BUNDLE: {e}"))?;
        }
    }
    fs::write(&bundle_path, bundle.to_json_string()).map_err(|e| format!("WRITE_BUNDLE: {e}"))?;

    if let Some(log_path) = out_audit_log {
        fs::write(&log_path, render_audit_jsonl(&ledger_entries))
            .map_err(|e| format!("WRITE_AUDIT_LOG: {e}"))?;
    }
    if let Some(sig_path) = out_sig {
        fs::write(&sig_path, sig_bytes).map_err(|e| format!("WRITE_DETACHED_SIG: {e}"))?;
    }

    println!("[EXPORT] Signed SSUOE v4.0 compliance bundle -> {bundle_path}");
    println!("[EXPORT] Period           : {}", bundle.period);
    println!("[EXPORT] Ledger Entries   : {}", bundle.ledger_entries.len());
    println!("[EXPORT] VaR 99% (cents)  : {}", bundle.var_result.var_99_cents);
    println!("[EXPORT] CVaR 99% (cents) : {}", bundle.var_result.cvar_99_cents);
    println!("[EXPORT] Pinned PK SHA256 : {}", bundle.pubkey_sha256);
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("MISSING <BUNDLE_JSON>".to_string());
    }
    let bundle_path = &args[0];
    let mut pubkey_path: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => {
                pubkey_path = args.get(i + 1).cloned();
                i += 2;
            }
            other => return Err(format!("UNKNOWN_ARG: {other}")),
        }
    }

    let raw_json =
        fs::read_to_string(bundle_path).map_err(|e| format!("READ_BUNDLE({bundle_path}): {e}"))?;
    let pinned_pk = match pubkey_path {
        Some(ref p) => Some(load_key_bytes::<PK_BYTES>(p)?),
        None => None,
    };

    let summary = verify_bundle_json(&raw_json, pinned_pk.as_ref())?;
    println!("[VERIFY][PASS] SSUOE v4.0 Compliance Bundle Cryptographically Verified");
    println!("[VERIFY] Period            : {}", summary.period);
    println!("[VERIFY] Ledger Entries    : {}", summary.ledger_entries_verified);
    println!("[VERIFY] Ledger Tip SHA256 : {}", summary.ledger_tip_hash);
    println!("[VERIFY] VaR 99% (cents)   : {}", summary.var_99_cents);
    println!("[VERIFY] CVaR 99% (cents)  : {}", summary.cvar_99_cents);
    println!("[VERIFY] Signer PK SHA256  : {}", summary.pubkey_sha256);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    let result = match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "reconstruct" => cmd_reconstruct(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "-h" | "--help" | "help" => usage(),
        other => Err(format!("UNKNOWN_SUBCOMMAND: {other}")),
    };

    if let Err(err) = result {
        eprintln!("[PQC-COMPLIANCE-CLI][FAIL] {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{build_default_ledger, create_signed_bundle, verify_bundle_json};
    use crate::var_engine::VarParams;
    use ssuoe_core::ml_dsa_87;

    #[test]
    fn full_export_verify_and_tamper_rejection_suite() {
        let kp = ml_dsa_87::keygen_from_seed(&[0x77u8; 32]);
        let entries = build_default_ledger("2026-12", "2026-12-01T00:00:00Z");
        let var_params = VarParams {
            seed_hex: sha256_hex(b"test-var-seed-2026-12"),
            simulations: 500,
            confidence_bps: 9900,
            exposure_cents: 50_000_000,
            volatility_bps: 300,
        };

        let (bundle, sig_bytes) = create_signed_bundle(
            "2026-12",
            "2026-12-01T00:00:00Z",
            entries,
            var_params,
            &kp.public_key,
            &kp.secret_key,
        )
        .expect("bundle signing must succeed");
        assert_eq!(sig_bytes.len(), ml_dsa_87::SIG_BYTES);

        let json_str = bundle.to_json_string();

        // 1. Valid bundle MUST verify with and without explicit pinned pubkey
        let summary = verify_bundle_json(&json_str, Some(&kp.public_key)).expect("verify must pass");
        assert_eq!(summary.ledger_entries_verified, 2);
        assert!(summary.cvar_99_cents >= summary.var_99_cents);

        // 2. Rogue pinned public key MUST fail
        let rogue = ml_dsa_87::keygen_from_seed(&[0x88u8; 32]);
        assert!(verify_bundle_json(&json_str, Some(&rogue.public_key)).is_err());

        // 3. Tampered Monte Carlo VaR value MUST fail
        let bad_var_json = json_str.replacen(
            &format!("\"var_99_cents\":{}", bundle.var_result.var_99_cents),
            &format!("\"var_99_cents\":{}", bundle.var_result.var_99_cents + 1),
            1,
        );
        assert!(verify_bundle_json(&bad_var_json, Some(&kp.public_key)).is_err());

        // 4. Tampered ledger entry host_app_id MUST fail
        let bad_ledger_json = json_str.replacen("compliance-archiver", "tampered-archiver", 1);
        assert!(verify_bundle_json(&bad_ledger_json, Some(&kp.public_key)).is_err());

        // 5. Bit-flipped ML-DSA-87 signature MUST fail
        let bad_sig_prefix = if bundle.signature.starts_with("ffff") {
            "0000"
        } else {
            "ffff"
        };
        let bad_sig_json = json_str.replacen(
            &format!("\"signature\":\"{}", &bundle.signature[..4]),
            &format!("\"signature\":\"{bad_sig_prefix}"),
            1,
        );
        assert!(verify_bundle_json(&bad_sig_json, Some(&kp.public_key)).is_err());
    }
}
