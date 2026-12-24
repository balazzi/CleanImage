//! Zero-Dependency C-ABI & WASM Export Boundary (Thread-Safe Mutex-Backed, Zero `static mut` UB)

use std::sync::{Mutex, OnceLock};

use crate::oshe_core::OmniSovereignSupervisor;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OsheTelemetryFfi {
    pub mlwe_signature_norm: i32,
    pub topological_betti_0: u32,
    pub topological_betti_1: i32,
    pub status_code: u32,
    pub ground_state_energy: f64,
    pub entropy_production: f64,
    pub quantum_purity: f64,
    pub sheaf_cohomology_error: f64,
}

static SUPERVISOR_SLOT: OnceLock<Mutex<OmniSovereignSupervisor>> = OnceLock::new();

fn supervisor_mutex() -> &'static Mutex<OmniSovereignSupervisor> {
    SUPERVISOR_SLOT.get_or_init(|| Mutex::new(OmniSovereignSupervisor::bootstrap()))
}

#[no_mangle]
pub extern "C" fn oshe_abi_struct_size() -> u32 {
    std::mem::size_of::<OsheTelemetryFfi>() as u32
}

#[no_mangle]
pub extern "C" fn oshe_execute_cycle_ffi() -> OsheTelemetryFfi {
    let mut guard = match supervisor_mutex().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let snap = guard.execute_autonomous_cycle();
    OsheTelemetryFfi {
        mlwe_signature_norm: snap.mlwe_signature_norm,
        topological_betti_0: snap.topological_betti_0 as u32,
        topological_betti_1: snap.topological_betti_1 as i32,
        status_code: if snap.system_autonomous_status == "OPTIMAL_SOVEREIGN_EQUILIBRIUM" {
            1
        } else {
            2
        },
        ground_state_energy: snap.ground_state_energy,
        entropy_production: snap.entropy_production,
        quantum_purity: snap.quantum_purity,
        sheaf_cohomology_error: snap.sheaf_cohomology_error,
    }
}
