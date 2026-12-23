//! Bit-exact cross-platform Monte Carlo Value-at-Risk (VaR 99% & CVaR 99%) Engine.
//! Uses SHAKE256 + 12-term integer Irwin-Hall normal approximation so Windows, Linux, and macOS
//! produce identical figures down to the exact cent with zero floating-point drift.

use ssuoe_core::ct::from_hex;
use ssuoe_core::keccak::Sponge;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarParams {
    pub seed_hex: String,
    pub simulations: u32,
    pub confidence_bps: u32,
    pub exposure_cents: u64,
    pub volatility_bps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarResult {
    pub var_99_cents: u64,
    pub cvar_99_cents: u64,
}

pub fn compute_deterministic_var(params: &VarParams) -> Result<VarResult, String> {
    if params.seed_hex.len() != 64 {
        return Err("VAR_SEED_MUST_BE_64_HEX_CHARS".to_string());
    }
    let seed_bytes = from_hex(&params.seed_hex).map_err(|e| format!("VAR_SEED_HEX: {e}"))?;
    if params.simulations < 100 || params.simulations > 200_000 {
        return Err(format!(
            "VAR_SIMULATIONS_OUT_OF_RANGE: {} (expected 100..=200000)",
            params.simulations
        ));
    }
    if params.confidence_bps != 9900 {
        return Err(format!(
            "VAR_UNSUPPORTED_CONFIDENCE_BPS: {} (expected 9900)",
            params.confidence_bps
        ));
    }
    if params.exposure_cents == 0 {
        return Err("VAR_EXPOSURE_MUST_BE_POSITIVE".to_string());
    }
    if params.volatility_bps == 0 || params.volatility_bps > 10_000 {
        return Err(format!(
            "VAR_VOLATILITY_OUT_OF_RANGE: {} bps",
            params.volatility_bps
        ));
    }

    let mut xof = Sponge::shake256();
    xof.absorb(b"SSUOE-V4-MC-VAR-1.0");
    xof.absorb(&seed_bytes);
    xof.absorb(&params.simulations.to_le_bytes());
    xof.finalize_xof(0x1f);

    let mut losses = Vec::with_capacity(params.simulations as usize);
    let mut raw = [0u8; 24];

    for _ in 0..params.simulations {
        xof.squeeze(&mut raw);
        // Irwin-Hall(12): sum of 12 independent U[0, 65535] minus 6*65535 => mean 0, std-dev 65535
        let mut sum: i64 = 0;
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for chunk in raw.chunks_exact(2) {
            sum += u16::from_le_bytes([chunk[0], chunk[1]]) as i64;
        }
        let z_scaled = sum - (6 * 65_535);
        let loss = if z_scaled > 0 {
            let num = (params.exposure_cents as i128)
                * (params.volatility_bps as i128)
                * (z_scaled as i128);
            (num / (10_000i128 * 65_535i128)) as u64
        } else {
            0
        };
        losses.push(loss);
    }

    losses.sort_unstable();
    let idx = (((params.simulations as usize) * (params.confidence_bps as usize)) / 10_000)
        .min(losses.len() - 1);
    let var_99_cents = losses[idx];

    let tail = &losses[idx..];
    let tail_sum: u128 = tail.iter().map(|&v| v as u128).sum();
    let cvar_99_cents = (tail_sum / (tail.len() as u128)) as u64;

    Ok(VarResult {
        var_99_cents,
        cvar_99_cents,
    })
}
