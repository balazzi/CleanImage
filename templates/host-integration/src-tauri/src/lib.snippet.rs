Register the adapter in the host application's src-tauri/src/lib.rs:
mod ssuoe_adapter;

pub fn run() {
    let ssuoe_state = ssuoe_adapter::init_universal_orchestrator_state("host-edge-node-01")
        .expect("SSUOE v4.0 fail-closed initialization failed");

    tauri::Builder::default()
        .manage(ssuoe_state)
        .invoke_handler(tauri::generate_handler![
            ssuoe_adapter::ssuoe_sign_host_attestation,
            // Append your host application's own Tauri commands below
        ])
        .run(tauri::generate_context!())
        .expect("error running Tauri host with SSUOE v4.0 orchestrator");
}
