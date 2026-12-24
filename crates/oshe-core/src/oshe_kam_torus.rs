//! Kolmogorov-Arnold-Moser (KAM) Invariant Torus Stability Checker (Standard Map Perturbation)

pub struct KamTorusStability;

impl KamTorusStability {
    /// Checks Chirikov-Taylor standard map stability: below critical K_c ~= 0.971635,
    /// golden-mean KAM invariant tori persist and confine orbital chaos.
    pub fn evaluate_torus_stability(perturbation_k: f64, steps: usize) -> (bool, f64) {
        let critical_k = 0.971_635;
        let mut p = (5.0_f64.sqrt() - 1.0) * 0.5; // golden mean winding number
        let mut theta = 0.1;
        let mut max_drift = 0.0f64;
        let p0 = p;

        for _ in 0..steps.max(1) {
            p += (perturbation_k / (2.0 * std::f64::consts::PI))
                * (2.0 * std::f64::consts::PI * theta).sin();
            theta = (theta + p).rem_euclid(1.0);
            max_drift = max_drift.max((p - p0).abs());
        }
        let torus_preserved = perturbation_k < critical_k && max_drift < 0.35;
        (torus_preserved, max_drift)
    }
}
