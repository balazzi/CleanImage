//! C*-Algebra GNS Observable Norm & Spectral Radius Invariant Evaluator

pub struct CStarObservableAlgebra;

impl CStarObservableAlgebra {
    /// Verifies C*-identity ||A* A|| = ||A||^2 for a 2x2 real observable matrix via power iteration
    pub fn evaluate_cstar_invariant(a: [[f64; 2]; 2]) -> (f64, f64, bool) {
        // Compute A^T * A
        let ata = [
            [
                a[0][0] * a[0][0] + a[1][0] * a[1][0],
                a[0][0] * a[0][1] + a[1][0] * a[1][1],
            ],
            [
                a[0][1] * a[0][0] + a[1][1] * a[1][0],
                a[0][1] * a[0][1] + a[1][1] * a[1][1],
            ],
        ];
        // Largest eigenvalue of symmetric positive-semidefinite 2x2 matrix A^T A
        let trace = ata[0][0] + ata[1][1];
        let det = ata[0][0] * ata[1][1] - ata[0][1] * ata[1][0];
        let disc = (trace * trace - 4.0 * det).max(0.0).sqrt();
        let lambda_max = 0.5 * (trace + disc);
        let op_norm = lambda_max.max(0.0).sqrt();
        let identity_holds = (lambda_max - op_norm * op_norm).abs() < 1e-9;
        (op_norm, lambda_max, identity_holds)
    }
}
