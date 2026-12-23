/**
 * CleanImage Server Platform Security Module (HSM + TEE + Confidential Computing)
 */
import { pkcs11Adapter } from '../../pqc/hsm/pkcs11.adapter.ts';
import { enclaveAdapter } from '../../pqc/hsm/enclave.adapter.ts';
import { detectSecurityHardware } from '../../orchestration/hardwareDetection.ts';

export function getServerSecurityPosture() {
  return {
    hsm: pkcs11Adapter.getStatus(),
    enclave: enclaveAdapter.generateAttestationQuote('cleanimage-server-node'),
    hardware: detectSecurityHardware(),
  };
}
