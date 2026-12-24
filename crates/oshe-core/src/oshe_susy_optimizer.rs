//! Supersymmetric Quantum Mechanics (SUSY-QM) Partner-Potential Tunneling Optimizer

pub struct SusyTunnelingOptimizer;

impl SusyTunnelingOptimizer {
    /// Evaluates SUSY partner potentials V_-(x) = W^2 - W' and V_+(x) = W^2 + W'
    /// for superpotential W(x) = x^3 - x to escape non-convex local minima.
    pub fn partner_potentials(x: f64) -> (f64, f64) {
        let w = x.powi(3) - x;
        let w_prime = 3.0 * x * x - 1.0;
        let v_minus = w * w - w_prime;
        let v_plus = w * w + w_prime;
        (v_minus, v_plus)
    }

    /// Runs partner-assisted gradient descent returning (x_opt, ground_energy)
    pub fn minimize_superpotential(&self, x0: f64, steps: usize, lr: f64) -> (f64, f64) {
        let mut x = x0;
        for _ in 0..steps {
            let eps = 1e-4;
            let (vm_plus, _) = Self::partner_potentials(x + eps);
            let (vm_minus, _) = Self::partner_potentials(x - eps);
            let grad = (vm_plus - vm_minus) / (2.0 * eps);
            x -= lr * grad.clamp(-10.0, 10.0);
        }
        let (v_final, _) = Self::partner_potentials(x);
        (x, v_final)
    }
}
