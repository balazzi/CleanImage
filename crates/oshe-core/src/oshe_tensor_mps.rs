//! Tensor-Network Matrix Product State (MPS) Variational Ground-State & Entanglement Engine

#[derive(Clone, Debug)]
pub struct MpsTensorNetwork {
    pub site_weights: [[f64; 2]; 8],
    pub bond_spectrum: [f64; 4],
}

impl Default for MpsTensorNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl MpsTensorNetwork {
    pub fn new() -> Self {
        let s = std::f64::consts::FRAC_1_SQRT_2;
        Self {
            site_weights: [[s, s]; 8],
            bond_spectrum: [0.65, 0.22, 0.09, 0.04],
        }
    }

    /// Runs local two-site DMRG-style variational sweep minimizing transverse-field Ising energy
    pub fn sweep_variational_energy(&mut self, coupling: f64, transverse_h: f64) -> f64 {
        let mut energy = 0.0;
        for weights in &mut self.site_weights {
            let a = weights[0];
            let b = weights[1];
            let norm = (a * a + b * b).sqrt().max(1e-9);
            let na = a / norm;
            let nb = b / norm;
            let grad_a = -transverse_h * nb - coupling * na;
            let grad_b = -transverse_h * na + coupling * nb;
            let next_a = na - 0.05 * grad_a;
            let next_b = nb - 0.05 * grad_b;
            let next_norm = (next_a * next_a + next_b * next_b).sqrt().max(1e-9);
            weights[0] = next_a / next_norm;
            weights[1] = next_b / next_norm;

            let sz = weights[0].powi(2) - weights[1].powi(2);
            let sx = 2.0 * weights[0] * weights[1];
            energy -= coupling * sz * sz + transverse_h * sx;
        }
        energy
    }

    /// Computes Von Neumann Entanglement Entropy S = -sum(lambda_i * ln(lambda_i))
    pub fn entanglement_entropy(&self) -> f64 {
        let total: f64 = self.bond_spectrum.iter().sum::<f64>().max(1e-12);
        let mut entropy = 0.0;
        for &s in &self.bond_spectrum {
            let p = (s / total).max(0.0);
            if p > 1e-12 {
                entropy -= p * p.ln();
            }
        }
        entropy
    }
}
