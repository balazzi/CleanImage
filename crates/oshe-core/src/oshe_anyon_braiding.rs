//! Topological Non-Abelian Fibonacci Anyon Braiding (Golden Ratio F-Matrix & R-Matrix)

use std::f64::consts::PI;

#[derive(Clone, Copy, Debug)]
pub struct Complex64 {
    pub re: f64,
    pub im: f64,
}

impl Complex64 {
    pub fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    pub fn from_polar(r: f64, theta: f64) -> Self {
        Self {
            re: r * theta.cos(),
            im: r * theta.sin(),
        }
    }

    pub fn cmul(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }

    pub fn cadd(self, rhs: Self) -> Self {
        Self {
            re: self.re + rhs.re,
            im: self.im + rhs.im,
        }
    }

    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }
}

pub struct FibonacciAnyonBraider {
    pub state: [Complex64; 2],
}

impl Default for FibonacciAnyonBraider {
    fn default() -> Self {
        Self::new()
    }
}

impl FibonacciAnyonBraider {
    pub fn new() -> Self {
        Self {
            state: [Complex64::new(1.0, 0.0), Complex64::new(0.0, 0.0)],
        }
    }

    /// Applies unitary elementary braid sigma_1 = R and sigma_2 = F * R * F^-1 (preserves ||psi||^2 = 1)
    pub fn apply_braid_word(&mut self, word: &[u8]) -> f64 {
        let phi = (1.0 + 5.0_f64.sqrt()) * 0.5;
        let inv_phi = 1.0 / phi;
        let inv_sqrt_phi = inv_phi.sqrt();

        // Fibonacci R-matrix diagonal phases: exp(-4*pi*i/5), exp(3*pi*i/5)
        let r0 = Complex64::from_polar(1.0, -4.0 * PI / 5.0);
        let r1 = Complex64::from_polar(1.0, 3.0 * PI / 5.0);

        for &gen in word {
            if gen % 2 == 0 {
                self.state[0] = self.state[0].cmul(r0);
                self.state[1] = self.state[1].cmul(r1);
            } else {
                // F-matrix (real orthogonal symmetric): [[1/phi, 1/sqrt(phi)], [1/sqrt(phi), -1/phi]]
                let f0 = Complex64::new(
                    inv_phi * self.state[0].re + inv_sqrt_phi * self.state[1].re,
                    inv_phi * self.state[0].im + inv_sqrt_phi * self.state[1].im,
                );
                let f1 = Complex64::new(
                    inv_sqrt_phi * self.state[0].re - inv_phi * self.state[1].re,
                    inv_sqrt_phi * self.state[0].im - inv_phi * self.state[1].im,
                );
                let rf0 = f0.cmul(r0);
                let rf1 = f1.cmul(r1);
                self.state[0] = Complex64::new(
                    inv_phi * rf0.re + inv_sqrt_phi * rf1.re,
                    inv_phi * rf0.im + inv_sqrt_phi * rf1.im,
                );
                self.state[1] = Complex64::new(
                    inv_sqrt_phi * rf0.re - inv_phi * rf1.re,
                    inv_sqrt_phi * rf0.im - inv_phi * rf1.im,
                );
            }
        }
        self.state[0].norm_sq() + self.state[1].norm_sq()
    }
}
