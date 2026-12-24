//! Malliavin Calculus Stochastic Greeks & Sovereign Stripe Treasury Volatility Hedger

#[derive(Clone, Debug)]
pub struct TreasuryGreeks {
    pub expected_arr_usd: f64,
    pub delta_sensitivity: f64,
    pub vega_volatility_exposure: f64,
    pub recommended_reserve_usd: f64,
}

pub struct MalliavinTreasuryEngine;

impl MalliavinTreasuryEngine {
    /// Estimates stochastic revenue Greeks via deterministic quasi-Monte-Carlo Malliavin weights
    pub fn evaluate_treasury_hedging(
        current_mrr_usd: f64,
        drift_mu: f64,
        volatility_sigma: f64,
        horizon_years: f64,
    ) -> TreasuryGreeks {
        let s0 = current_mrr_usd.max(1.0) * 12.0;
        let t = horizon_years.max(0.1);
        let sigma = volatility_sigma.clamp(0.01, 2.0);
        let strike = s0 * 0.90;

        // Deterministic antithetic standard normal quantiles
        let z_samples = [-1.645, -1.036, -0.524, -0.125, 0.125, 0.524, 1.036, 1.645];
        let n = z_samples.len() as f64;
        let mut payoff_sum = 0.0;
        let mut delta_sum = 0.0;
        let mut vega_sum = 0.0;

        for &z in &z_samples {
            let st = s0 * ((drift_mu - 0.5 * sigma * sigma) * t + sigma * t.sqrt() * z).exp();
            let payoff = (st - strike).max(0.0);
            payoff_sum += payoff;
            // Malliavin Delta weight: W_T / (S_0 * sigma * T)
            let delta_weight = z / (s0 * sigma * t.sqrt());
            delta_sum += payoff * delta_weight;
            // Malliavin Vega weight: (z^2 - 1) / sigma - z * sqrt(T)
            let vega_weight = (z * z - 1.0) / sigma - z * t.sqrt();
            vega_sum += payoff * vega_weight;
        }

        let expected_arr = s0 * (drift_mu * t).exp();
        let delta = (delta_sum / n).clamp(0.0, 2.0);
        let vega = (vega_sum / n).abs();
        let reserve = (payoff_sum / n * 0.15 + sigma * s0 * 0.12).max(s0 * 0.08);

        TreasuryGreeks {
            expected_arr_usd: expected_arr,
            delta_sensitivity: delta,
            vega_volatility_exposure: vega,
            recommended_reserve_usd: reserve,
        }
    }
}
