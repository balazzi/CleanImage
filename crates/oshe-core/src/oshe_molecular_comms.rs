//! Molecular-Inspired Support & Communications Boltzmann Priority Router

#[derive(Clone, Debug)]
pub struct SupportMessage {
    pub ticket_id: u64,
    pub severity: f64,
    pub customer_tier_weight: f64,
}

#[derive(Clone, Debug)]
pub struct RoutingDecision {
    pub ticket_id: u64,
    pub boltzmann_priority: f64,
    pub channel: &'static str,
}

pub struct MolecularCommsEngine {
    pub temperature: f64,
}

impl Default for MolecularCommsEngine {
    fn default() -> Self {
        Self::new(0.5)
    }
}

impl MolecularCommsEngine {
    pub fn new(temperature: f64) -> Self {
        Self {
            temperature: temperature.max(0.05),
        }
    }

    /// Computes softmax Boltzmann weights across queued customer tickets
    pub fn route_batch(&self, tickets: &[SupportMessage]) -> Vec<RoutingDecision> {
        if tickets.is_empty() {
            return Vec::new();
        }
        let energies: Vec<f64> = tickets
            .iter()
            .map(|t| (t.severity * t.customer_tier_weight).clamp(0.0, 20.0))
            .collect();
        let max_e = energies.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let weights: Vec<f64> = energies
            .iter()
            .map(|&e| ((e - max_e) / self.temperature).exp())
            .collect();
        let partition_z: f64 = weights.iter().sum::<f64>().max(1e-12);

        tickets
            .iter()
            .zip(weights.iter())
            .map(|(t, &w)| {
                let prob = w / partition_z;
                let channel = if t.severity >= 0.85 {
                    "ESCALATE_SOVEREIGN_OWNER_CONCIERGE"
                } else if t.severity >= 0.5 {
                    "AUTONOMOUS_AI_SPECIALIST_AGENT"
                } else {
                    "INSTANT_SHEAF_KB_AUTO_RESOLVE"
                };
                RoutingDecision {
                    ticket_id: t.ticket_id,
                    boltzmann_priority: prob,
                    channel,
                }
            })
            .collect()
    }
}
