//! p-adic Ultrametric Valuation & Hierarchical Threat Taxonomy Tree
//! Satisfies the Strong Triangle Inequality: |x + y|_p <= max(|x|_p, |y|_p)

pub struct PadicUltrametricTree;

impl PadicUltrametricTree {
    /// Computes p-adic norm |n|_p = p^(-v_p(n)) where v_p(n) is the highest power of prime p dividing n
    pub fn padic_norm(n: i64, p: u64) -> f64 {
        if n == 0 {
            return 0.0;
        }
        let prime = p.max(2);
        let mut val = n.unsigned_abs();
        let mut vp = 0i32;
        while val.is_multiple_of(prime) {
            val /= prime;
            vp += 1;
        }
        (prime as f64).powi(-vp)
    }

    /// Computes ultrametric distance d_p(a, b) = |a - b|_p
    pub fn ultrametric_distance(a: i64, b: i64, p: u64) -> f64 {
        Self::padic_norm(a.wrapping_sub(b), p)
    }
}
