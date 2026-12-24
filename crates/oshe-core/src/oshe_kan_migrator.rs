//! Kolmogorov-Arnold Network (KAN) Cubic B-Spline Zero-Downtime Schema Migrator

#[derive(Clone, Debug)]
pub struct KanSplineMigrator {
    pub control_points: [f64; 6],
}

impl Default for KanSplineMigrator {
    fn default() -> Self {
        Self::new()
    }
}

impl KanSplineMigrator {
    pub fn new() -> Self {
        Self {
            control_points: [0.0, 0.25, 0.55, 0.78, 0.92, 1.0],
        }
    }

    /// Evaluates uniform cubic B-spline basis blend phi(x) for smooth metric/schema mapping
    pub fn evaluate_spline(&self, x: f64) -> f64 {
        let clamped = x.clamp(0.0, 1.0);
        let scaled = clamped * 2.0;
        let seg = (scaled.floor() as usize).min(2);
        let u = scaled - (seg as f64);

        let b0 = (1.0 - u).powi(3) / 6.0;
        let b1 = (3.0 * u.powi(3) - 6.0 * u.powi(2) + 4.0) / 6.0;
        let b2 = (-3.0 * u.powi(3) + 3.0 * u.powi(2) + 3.0 * u + 1.0) / 6.0;
        let b3 = u.powi(3) / 6.0;

        b0 * self.control_points[seg]
            + b1 * self.control_points[seg + 1]
            + b2 * self.control_points[seg + 2]
            + b3 * self.control_points[seg + 3]
    }
}
