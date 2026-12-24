//! Symplectic Stormer-Verlet Hamiltonian Monte Carlo (HMC) Posterior Sampler

#[derive(Clone, Debug)]
pub struct SymplecticHmcSampler {
    pub position: [f64; 4],
    pub momentum: [f64; 4],
}

impl Default for SymplecticHmcSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl SymplecticHmcSampler {
    pub fn new() -> Self {
        Self {
            position: [0.25, -0.15, 0.4, -0.3],
            momentum: [0.5, 0.25, -0.35, 0.2],
        }
    }

    fn potential_energy(q: &[f64; 4]) -> f64 {
        0.5 * q.iter().map(|&x| x * x).sum::<f64>()
    }

    fn kinetic_energy(p: &[f64; 4]) -> f64 {
        0.5 * p.iter().map(|&v| v * v).sum::<f64>()
    }

    /// Executes L symplectic leapfrog steps and returns (initial_H, final_H, drift)
    pub fn leapfrog_trajectory(&mut self, eps: f64, steps: usize) -> (f64, f64, f64) {
        let h0 = Self::potential_energy(&self.position) + Self::kinetic_energy(&self.momentum);
        let mut q = self.position;
        let mut p = self.momentum;

        // Half-step momentum
        for i in 0..4 {
            p[i] -= 0.5 * eps * q[i];
        }
        for s in 0..steps {
            for i in 0..4 {
                q[i] += eps * p[i];
            }
            let factor = if s + 1 < steps { 1.0 } else { 0.5 };
            for i in 0..4 {
                p[i] -= factor * eps * q[i];
            }
        }
        self.position = q;
        self.momentum = p;

        let h1 = Self::potential_energy(&self.position) + Self::kinetic_energy(&self.momentum);
        (h0, h1, (h1 - h0).abs())
    }
}
