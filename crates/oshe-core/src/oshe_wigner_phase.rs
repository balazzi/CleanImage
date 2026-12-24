//! Discrete Wigner Quasi-Probability Phase-Space Analyzer (Negativity Anomaly Indicator)

pub struct WignerPhaseSpace;

impl WignerPhaseSpace {
    /// Evaluates Wigner function W(q, p) on a 4-point discrete state vector and computes
    /// total negativity volume N = sum(max(0, -W(q,p)))
    pub fn compute_wigner_negativity(amplitudes: &[f64; 4]) -> f64 {
        let norm_sq: f64 = amplitudes.iter().map(|&a| a * a).sum::<f64>().max(1e-12);
        let psi = [
            amplitudes[0] / norm_sq.sqrt(),
            amplitudes[1] / norm_sq.sqrt(),
            amplitudes[2] / norm_sq.sqrt(),
            amplitudes[3] / norm_sq.sqrt(),
        ];

        let mut negativity = 0.0;
        for q in 0..4usize {
            for p in 0..4usize {
                let mut w = 0.0;
                for y in 0..4usize {
                    let plus = (q + y) % 4;
                    let minus = (q + 4 - y) % 4;
                    let phase = ((std::f64::consts::PI * (p * y) as f64) / 2.0).cos();
                    w += psi[plus] * psi[minus] * phase;
                }
                w *= 0.25;
                if w < 0.0 {
                    negativity += -w;
                }
            }
        }
        negativity
    }
}
