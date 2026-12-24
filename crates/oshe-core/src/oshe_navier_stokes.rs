//! Incompressible Navier-Stokes Traffic Fluid Solver & Reynolds Number DDoS Turbulence Guard

#[derive(Clone, Debug)]
pub struct TrafficFluidSnapshot {
    pub reynolds_number: f64,
    pub regime: &'static str,
    pub max_velocity: f64,
    pub viscous_dissipation: f64,
}

#[derive(Clone, Debug)]
pub struct NavierStokesTrafficEngine {
    pub velocity_field: [f64; 16],
    pub viscosity_nu: f64,
}

impl Default for NavierStokesTrafficEngine {
    fn default() -> Self {
        Self::new(0.08)
    }
}

impl NavierStokesTrafficEngine {
    pub fn new(viscosity_nu: f64) -> Self {
        Self {
            velocity_field: [1.0; 16],
            viscosity_nu: viscosity_nu.max(1e-4),
        }
    }

    /// 1D Burgers-Navier-Stokes advection-diffusion step for request packet flow
    pub fn step_traffic_fluid(&mut self, ingress_pressure: f64, dt: f64) -> TrafficFluidSnapshot {
        let prev = self.velocity_field;
        let dx = 1.0;
        let mut max_v = 0.0f64;
        let mut dissipation = 0.0f64;

        for i in 0..16 {
            let left = prev[(i + 15) % 16];
            let curr = prev[i];
            let right = prev[(i + 1) % 16];
            let advection = -curr * (right - left) / (2.0 * dx);
            let diffusion = self.viscosity_nu * (right - 2.0 * curr + left) / (dx * dx);
            let forcing = if i == 0 { ingress_pressure * 0.1 } else { 0.0 };
            let next_v = (curr + dt * (advection + diffusion + forcing)).clamp(0.0, 500.0);
            self.velocity_field[i] = next_v;
            max_v = max_v.max(next_v);
            let grad = (right - left) / (2.0 * dx);
            dissipation += self.viscosity_nu * grad * grad;
        }

        let char_len = 16.0;
        let reynolds = (max_v * char_len) / self.viscosity_nu;
        let regime = if reynolds > 2300.0 {
            "TURBULENT_DDOS_SURGE"
        } else if reynolds > 1200.0 {
            "TRANSITIONAL_PRESSURE"
        } else {
            "LAMINAR_STEADY_FLOW"
        };

        TrafficFluidSnapshot {
            reynolds_number: reynolds,
            regime,
            max_velocity: max_v,
            viscous_dissipation: dissipation,
        }
    }
}
