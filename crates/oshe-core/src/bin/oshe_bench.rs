//! Sub-Millisecond Bare-Metal Microbenchmark Suite for OSHE Core Kernels

use std::time::Instant;

use oshe_core::oshe_closed_loop::ClosedLoopSovereignKernel;
use oshe_core::oshe_core::{PolyRing, PqcVault};

fn main() {
    let vault = PqcVault::new(0x1234_5678_9ABC_DEF0);
    let mut poly = vault.public_matrix_a[0][0];

    let ntt_iters = 5_000usize;
    let t0 = Instant::now();
    for _ in 0..ntt_iters {
        poly.ntt(&vault.zetas);
    }
    let ntt_ns = t0.elapsed().as_nanos() / (ntt_iters as u128);
    let sink_ntt = poly.coeffs[0];

    let mut kernel = ClosedLoopSovereignKernel::bootstrap();
    let cycle_iters = 200usize;
    let t1 = Instant::now();
    let mut last_energy = 0.0;
    for _ in 0..cycle_iters {
        let rep = kernel.tick();
        last_energy = rep.core.ground_state_energy;
    }
    let cycle_us = (t1.elapsed().as_nanos() as f64) / ((cycle_iters as f64) * 1000.0);

    let err = [PolyRing::new(), PolyRing::new()];
    let commit = vault.generate_mlwe_commitment(&err);

    println!(
        "{{\"bench\":\"OSHE_BARE_METAL\",\"nttAvgNs\":{},\"closedLoopAvgUs\":{:.3},\"sinkNtt\":{},\"mlweCommit0\":{},\"lastEnergy\":{:.4}}}",
        ntt_ns, cycle_us, sink_ntt, commit[0].coeffs[0], last_energy
    );
}
