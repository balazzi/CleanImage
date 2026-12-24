//! Gromov-Hausdorff Metric-Space Isometry Comparator for Multi-Region Service Graphs

pub struct GromovHausdorffMetric;

impl GromovHausdorffMetric {
    /// Computes distortion upper bound d_GH(X, Y) <= 0.5 * max_{i,j} |d_X(i,j) - d_Y(i,j)|
    pub fn distortion_distance<const N: usize>(
        dist_x: &[[f64; N]; N],
        dist_y: &[[f64; N]; N],
    ) -> f64 {
        let mut max_diff = 0.0f64;
        for i in 0..N {
            for j in 0..N {
                let diff = (dist_x[i][j] - dist_y[i][j]).abs();
                if diff > max_diff {
                    max_diff = diff;
                }
            }
        }
        0.5 * max_diff
    }
}
