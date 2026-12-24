//! Minkowski Spacetime Causal Event Ordering & Replay-Spoofing Light-Cone Verifier
//! ds^2 = -c^2 dt^2 + dx^2 + dy^2 + dz^2 (Timelike ds^2 < 0 => causally connected)

#[derive(Clone, Copy, Debug)]
pub struct SpacetimeEvent {
    pub t_sec: f64,
    pub x_km: f64,
    pub y_km: f64,
    pub z_km: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalRelation {
    TimelikeValid,
    LightlikeBoundary,
    SpacelikeImpossibleSpoof,
    RetrogradeReplayViolation,
}

pub struct MinkowskiCausalEngine {
    /// Effective fiber-optic propagation velocity in km/s (~200,000 km/s in glass fiber)
    pub propagation_speed_km_s: f64,
}

impl Default for MinkowskiCausalEngine {
    fn default() -> Self {
        Self::new(200_000.0)
    }
}

impl MinkowskiCausalEngine {
    pub fn new(propagation_speed_km_s: f64) -> Self {
        Self {
            propagation_speed_km_s: propagation_speed_km_s.max(1.0),
        }
    }

    /// Evaluates Lorentz-invariant interval between sequential authentication or license events
    pub fn verify_causal_transition(
        &self,
        prev: SpacetimeEvent,
        next: SpacetimeEvent,
    ) -> (f64, CausalRelation) {
        let dt = next.t_sec - prev.t_sec;
        if dt < 0.0 {
            return (f64::INFINITY, CausalRelation::RetrogradeReplayViolation);
        }
        let dx = next.x_km - prev.x_km;
        let dy = next.y_km - prev.y_km;
        let dz = next.z_km - prev.z_km;
        let spatial_sq = dx * dx + dy * dy + dz * dz;
        let cdt_sq = (self.propagation_speed_km_s * dt).powi(2);
        let ds_sq = spatial_sq - cdt_sq;

        let relation = if ds_sq < -1e-6 {
            CausalRelation::TimelikeValid
        } else if ds_sq.abs() <= 1e-6 {
            CausalRelation::LightlikeBoundary
        } else {
            CausalRelation::SpacelikeImpossibleSpoof
        };
        (ds_sq, relation)
    }
}
