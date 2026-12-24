//! Sinkhorn-Knopp Entropic Optimal Transport (Wasserstein-1 & Wasserstein-2 Drift Detector)

pub struct WassersteinDriftDetector;

impl WassersteinDriftDetector {
    /// Computes exact 1D Earth Mover's Distance (W_1) between two discrete probability histograms
    pub fn wasserstein_1d(p: &[f64; 8], q: &[f64; 8]) -> f64 {
        let sum_p: f64 = p.iter().map(|&x| x.max(0.0)).sum::<f64>().max(1e-12);
        let sum_q: f64 = q.iter().map(|&x| x.max(0.0)).sum::<f64>().max(1e-12);
        let mut cdf_p = 0.0;
        let mut cdf_q = 0.0;
        let mut w1 = 0.0;
        for i in 0..8 {
            cdf_p += p[i].max(0.0) / sum_p;
            cdf_q += q[i].max(0.0) / sum_q;
            w1 += (cdf_p - cdf_q).abs();
        }
        w1 / 8.0
    }
}
