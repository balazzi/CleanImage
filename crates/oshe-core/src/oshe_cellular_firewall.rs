//! Functorial Cellular Automata Edge Firewall (Immune Cell Isolation Lattice)

#[derive(Clone, Debug)]
pub struct CellularAutomataFirewall {
    pub grid: [u8; 32],
    pub generation: u64,
}

impl Default for CellularAutomataFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl CellularAutomataFirewall {
    pub fn new() -> Self {
        Self {
            grid: [0; 32],
            generation: 0,
        }
    }

    pub fn inject_threat_cell(&mut self, cell: usize, threat_level: u8) {
        self.grid[cell % 32] = threat_level;
    }

    /// Evolves 1D immune lattice: cells surrounded by high threat auto-quarantine (value 2)
    pub fn evolve_immune_step(&mut self) -> usize {
        let prev = self.grid;
        let mut quarantined = 0usize;
        for i in 0..32 {
            let left = prev[(i + 31) % 32];
            let center = prev[i];
            let right = prev[(i + 1) % 32];
            let next_val = if center >= 1 || (left >= 1 && right >= 1) {
                2
            } else {
                0
            };
            self.grid[i] = next_val;
            if next_val >= 2 {
                quarantined += 1;
            }
        }
        self.generation += 1;
        quarantined
    }

    pub fn clear_quarantine(&mut self) {
        self.grid = [0; 32];
    }
}
