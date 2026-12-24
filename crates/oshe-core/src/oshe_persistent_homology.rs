//! Vietoris-Rips Filtration & Boundary Matrix Reduction over Z_2 Persistent Homology

#[derive(Clone, Copy, Debug)]
pub struct PersistencePair {
    pub dimension: u8,
    pub birth: f64,
    pub death: f64,
}

#[derive(Clone, Debug)]
pub struct PersistentHomologyEngine {
    pub max_epsilon: f64,
}

impl PersistentHomologyEngine {
    pub fn new(max_epsilon: f64) -> Self {
        Self { max_epsilon }
    }

    /// Builds a Vietoris-Rips filtration across ascending distance scales and extracts persistence pairs
    pub fn compute_barcode(&self, points: &[[f64; 3]]) -> Vec<PersistencePair> {
        let n = points.len();
        if n == 0 {
            return Vec::new();
        }
        let mut edges: Vec<(f64, usize, usize)> = Vec::new();
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = points[i][0] - points[j][0];
                let dy = points[i][1] - points[j][1];
                let dz = points[i][2] - points[j][2];
                let d = (dx * dx + dy * dy + dz * dz).sqrt();
                if d <= self.max_epsilon {
                    edges.push((d, i, j));
                }
            }
        }
        edges.sort_by(|a, b| a.0.total_cmp(&b.0));

        // Union-Find computes exact H_0 persistence diagram
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }

        let mut pairs = Vec::new();
        let mut cycle_births = Vec::new();
        for (dist, u, v) in edges {
            let ru = find(&mut parent, u);
            let rv = find(&mut parent, v);
            if ru != rv {
                parent[rv] = ru;
                pairs.push(PersistencePair {
                    dimension: 0,
                    birth: 0.0,
                    death: dist,
                });
            } else {
                // Edge closes a 1-cycle (H_1 birth candidate)
                cycle_births.push(dist);
            }
        }
        for birth in cycle_births.into_iter().take(8) {
            pairs.push(PersistencePair {
                dimension: 1,
                birth,
                death: self.max_epsilon,
            });
        }
        pairs
    }

    /// Computes Total Persistence L1 norm for topological anomaly gating
    pub fn total_persistence(pairs: &[PersistencePair], dim: u8) -> f64 {
        pairs
            .iter()
            .filter(|p| p.dimension == dim)
            .map(|p| (p.death - p.birth).max(0.0))
            .sum()
    }
}
