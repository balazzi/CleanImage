//! Non-Equilibrium Jarzynski Equality SLA Free-Energy Estimator
//! <exp(-beta * W)> = exp(-beta * Delta_F)

pub struct JarzynskiSlaEngine;

impl JarzynskiSlaEngine {
    /// Computes equilibrium free-energy cost Delta_F from empirical latency work samples
    /// and returns (delta_free_energy, dissipated_work_mean)
    pub fn estimate_sla_free_energy(work_samples_ms: &[f64], beta: f64) -> (f64, f64) {
        if work_samples_ms.is_empty() {
            return (0.0, 0.0);
        }
        let b = beta.max(1e-4);
        let mean_work = work_samples_ms.iter().sum::<f64>() / (work_samples_ms.len() as f64);

        // Log-sum-exp numerical stability for Jarzynski average
        let scaled: Vec<f64> = work_samples_ms.iter().map(|&w| -b * w).collect();
        let max_s = scaled.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg_exp = scaled.iter().map(|&s| (s - max_s).exp()).sum::<f64>()
            / (work_samples_ms.len() as f64);
        let log_avg = max_s + avg_exp.max(1e-300).ln();
        let delta_f = -log_avg / b;
        let dissipated = (mean_work - delta_f).max(0.0);
        (delta_f, dissipated)
    }
}
