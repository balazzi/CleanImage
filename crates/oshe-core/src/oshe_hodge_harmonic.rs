//! Combinatorial Hodge Decomposition on Directed Transaction & Traffic Graphs
//! Decomposes edge flow f = grad(s) + curl*(w) + harmonic(h)

#[derive(Clone, Debug)]
pub struct HodgeDecompositionResult {
    pub gradient_energy: f64,
    pub curl_energy: f64,
    pub harmonic_residual: f64,
    pub circular_wash_detected: bool,
}

pub struct HodgeLaplacianEngine;

impl HodgeLaplacianEngine {
    /// Decomposes a 3-edge triangular transaction cycle (0->1, 1->2, 2->0) into exact gradient + curl components
    pub fn decompose_triangle_flow(edge_flows: [f64; 3]) -> HodgeDecompositionResult {
        // Curl around triangle = average cyclic circulation
        let curl = (edge_flows[0] + edge_flows[1] + edge_flows[2]) / 3.0;
        let grad_flow = [
            edge_flows[0] - curl,
            edge_flows[1] - curl,
            edge_flows[2] - curl,
        ];
        let gradient_energy: f64 = grad_flow.iter().map(|&x| x * x).sum();
        let curl_energy = 3.0 * curl * curl;
        let harmonic_residual = (grad_flow[0] + grad_flow[1] + grad_flow[2]).abs();

        HodgeDecompositionResult {
            gradient_energy,
            curl_energy,
            harmonic_residual,
            circular_wash_detected: curl_energy > gradient_energy * 0.5 && curl_energy > 1e-4,
        }
    }
}
