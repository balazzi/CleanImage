//! Mean Field Game (Coupled HJB + Fokker-Planck) Dynamic Pricing & Congestion Equilibrium

#[derive(Clone, Debug)]
pub struct MeanFieldEquilibrium {
    pub equilibrium_price_usd: f64,
    pub mean_demand_density: f64,
    pub nash_residual: f64,
}

pub struct MeanFieldGameSolver;

impl MeanFieldGameSolver {
    /// Iteratively solves coupled HJB best-response & Fokker-Planck population density
    pub fn solve_pricing_equilibrium(
        base_price_usd: f64,
        elasticity: f64,
        congestion_cost: f64,
        iterations: usize,
    ) -> MeanFieldEquilibrium {
        let mut price = base_price_usd.max(1.0);
        let mut density = 0.5;
        let mut residual = 0.0;

        for _ in 0..iterations.max(1) {
            // Fokker-Planck stationary demand density m*(p)
            let next_density = (-(elasticity * (price / base_price_usd - 1.0))).exp().clamp(0.05, 2.0);
            // HJB optimal control price adjustment
            let target_price = base_price_usd * (1.0 + congestion_cost * (next_density - 0.5));
            let next_price = 0.7 * price + 0.3 * target_price;
            residual = (next_price - price).abs() + (next_density - density).abs();
            price = next_price;
            density = next_density;
        }

        MeanFieldEquilibrium {
            equilibrium_price_usd: price,
            mean_demand_density: density,
            nash_residual: residual,
        }
    }
}
