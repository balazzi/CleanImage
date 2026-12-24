//! Wilsonian Renormalization Group (RG) Multi-Scale Block-Spin Coarse-Graining

pub struct RenormalizationGroupEngine;

impl RenormalizationGroupEngine {
    /// Applies Kadanoff majority-rule block-spin decimation across 2-element cells
    /// Returns (coarse_signal, beta_function_flow)
    pub fn coarse_grain_step(fine_signal: &[f64]) -> (Vec<f64>, f64) {
        if fine_signal.len() < 2 {
            return (fine_signal.to_vec(), 0.0);
        }
        let mut coarse = Vec::with_capacity(fine_signal.len() / 2);
        for pair in fine_signal.as_chunks::<2>().0 {
            let avg = 0.5 * (pair[0] + pair[1]);
            // Nonlinear RG fixed-point flow tanh(1.4 * x)
            coarse.push((1.4 * avg).tanh());
        }
        let fine_energy: f64 =
            fine_signal.iter().map(|&x| x.abs()).sum::<f64>() / (fine_signal.len() as f64);
        let coarse_energy: f64 =
            coarse.iter().map(|&x| x.abs()).sum::<f64>() / (coarse.len().max(1) as f64);
        let beta_flow = coarse_energy - fine_energy;
        (coarse, beta_flow)
    }
}
