//! Information Geometry & Fisher-Rao Natural Gradient Geodesic Optimizer

#[derive(Clone, Debug)]
pub struct FisherGeodesicOptimizer {
    pub params: [f64; 4],
    pub fisher_diag: [f64; 4],
}

impl Default for FisherGeodesicOptimizer {
    fn default() -> Self {
        Self::new()
    }
}

impl FisherGeodesicOptimizer {
    pub fn new() -> Self {
        Self {
            params: [0.5, 0.5, 0.5, 0.5],
            fisher_diag: [1.0, 1.0, 1.0, 1.0],
        }
    }

    /// Natural gradient step: theta_{t+1} = theta_t - lr * F(theta)^-1 * grad
    /// Returns geodesic step length ds = sqrt(dtheta^T * F * dtheta)
    pub fn natural_gradient_step(&mut self, euclidean_grad: [f64; 4], lr: f64) -> f64 {
        let mut geodesic_sq = 0.0;
        for i in 0..4 {
            // Exponential moving average of squared score (empirical Fisher diagonal)
            self.fisher_diag[i] =
                (0.9 * self.fisher_diag[i] + 0.1 * euclidean_grad[i].powi(2)).max(1e-4);
            let delta = -lr * euclidean_grad[i] / self.fisher_diag[i];
            self.params[i] += delta;
            geodesic_sq += delta * delta * self.fisher_diag[i];
        }
        geodesic_sq.sqrt()
    }
}
