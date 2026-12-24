//! Koopman Operator & Dynamic Mode Decomposition (DMD) Linear-Lifted Load Predictor

pub struct KoopmanDmdPredictor;

impl KoopmanDmdPredictor {
    /// Estimates dominant Koopman eigenvalue lambda from scalar/observable trajectory
    /// and forecasts `horizon` steps ahead via linear operator evolution.
    pub fn forecast_dominant_mode(series: &[f64], horizon: usize) -> (f64, f64) {
        if series.len() < 2 {
            return (1.0, series.first().copied().unwrap_or(0.0));
        }
        let mut num = 0.0;
        let mut den = 0.0;
        for w in series.windows(2) {
            num += w[0] * w[1];
            den += w[0] * w[0];
        }
        let lambda = if den.abs() > 1e-12 {
            (num / den).clamp(0.1, 2.0)
        } else {
            1.0
        };
        let last = *series.last().unwrap_or(&0.0);
        let forecast = last * lambda.powi(horizon as i32);
        (lambda, forecast)
    }
}
