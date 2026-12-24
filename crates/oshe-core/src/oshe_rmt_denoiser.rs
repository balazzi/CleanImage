//! Random Matrix Theory (RMT) Marchenko-Pastur Eigenvalue Bulk Denoiser

#[derive(Clone, Debug)]
pub struct RmtDenoiseReport {
    pub mp_upper_edge: f64,
    pub mp_lower_edge: f64,
    pub signal_spikes: usize,
    pub cleaned_eigenvalues: Vec<f64>,
}

pub struct RmtCovarianceDenoiser;

impl RmtCovarianceDenoiser {
    /// Computes Marchenko-Pastur upper/lower bulk bounds lambda_+/- = sigma^2 * (1 +/- sqrt(q))^2
    /// and clips noise-bulk eigenvalues to average bulk power while preserving genuine threat spikes.
    pub fn denoise_spectrum(
        eigenvalues: &[f64],
        aspect_ratio_q: f64,
        variance_sigma2: f64,
    ) -> RmtDenoiseReport {
        let q = aspect_ratio_q.clamp(0.01, 1.0);
        let sq = q.sqrt();
        let mp_upper = variance_sigma2 * (1.0 + sq).powi(2);
        let mp_lower = variance_sigma2 * (1.0 - sq).powi(2);

        let mut bulk_sum = 0.0;
        let mut bulk_cnt = 0usize;
        let mut spikes = 0usize;
        for &ev in eigenvalues {
            if ev > mp_upper {
                spikes += 1;
            } else {
                bulk_sum += ev;
                bulk_cnt += 1;
            }
        }
        let bulk_mean = if bulk_cnt > 0 {
            bulk_sum / (bulk_cnt as f64)
        } else {
            variance_sigma2
        };

        let cleaned = eigenvalues
            .iter()
            .map(|&ev| if ev > mp_upper { ev } else { bulk_mean })
            .collect();

        RmtDenoiseReport {
            mp_upper_edge: mp_upper,
            mp_lower_edge: mp_lower,
            signal_spikes: spikes,
            cleaned_eigenvalues: cleaned,
        }
    }
}
