//! Surface Code Quantum Error Correction (Distance-3 Plaquette Stabilizers & Syndrome Decoder)

#[derive(Clone, Debug)]
pub struct SurfaceCodeQec {
    /// 9 data qubits on a 3x3 lattice (0 = clean, 1 = bit-flip error)
    pub data_qubits: [u8; 9],
}

impl Default for SurfaceCodeQec {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceCodeQec {
    pub fn new() -> Self {
        Self {
            data_qubits: [0; 9],
        }
    }

    pub fn inject_bit_flip(&mut self, qubit_idx: usize) {
        self.data_qubits[qubit_idx % 9] ^= 1;
    }

    /// Evaluates 4 Z-plaquette parity stabilizers on the 3x3 surface patch
    pub fn measure_syndromes(&self) -> [u8; 4] {
        let q = &self.data_qubits;
        [
            q[0] ^ q[1] ^ q[3] ^ q[4],
            q[1] ^ q[2] ^ q[4] ^ q[5],
            q[3] ^ q[4] ^ q[6] ^ q[7],
            q[4] ^ q[5] ^ q[7] ^ q[8],
        ]
    }

    /// Minimum-weight single-qubit lookup decoder restoring logical zero state
    pub fn decode_and_correct(&mut self) -> bool {
        let s = self.measure_syndromes();
        let target = match s {
            [0, 0, 0, 0] => None,
            [1, 0, 0, 0] => Some(0),
            [1, 1, 0, 0] => Some(1),
            [0, 1, 0, 0] => Some(2),
            [1, 0, 1, 0] => Some(3),
            [1, 1, 1, 1] => Some(4),
            [0, 1, 0, 1] => Some(5),
            [0, 0, 1, 0] => Some(6),
            [0, 0, 1, 1] => Some(7),
            [0, 0, 0, 1] => Some(8),
            _ => None,
        };
        if let Some(idx) = target {
            self.data_qubits[idx] ^= 1;
            true
        } else {
            s == [0, 0, 0, 0]
        }
    }
}
