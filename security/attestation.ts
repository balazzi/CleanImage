/**
 * CleanImage Hardware & Software Runtime Attestation Engine
 */
import { enclaveAdapter, type EnclaveAttestationQuote } from '../pqc/hsm/enclave.adapter.ts';
import { probeHardwareCapabilities } from '../utils/hardwareProbe.ts';
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';

export interface RuntimeAttestationReport {
  readonly verified: boolean;
  readonly component: string;
  readonly quote: EnclaveAttestationQuote;
  readonly runtimeFingerprint: string;
  readonly nodeVersion: string;
  readonly opensslVersion: string;
}

export function attestRuntimeComponent(component: string): RuntimeAttestationReport {
  const hw = probeHardwareCapabilities();
  const quote = enclaveAdapter.generateAttestationQuote(component);
  const runtimeFingerprint = sha3Hex(`${component}|${hw.platform}|${hw.arch}|${hw.nodeVersion}|${hw.opensslVersion}`);
  return {
    verified: quote.verified,
    component,
    quote,
    runtimeFingerprint,
    nodeVersion: hw.nodeVersion,
    opensslVersion: hw.opensslVersion,
  };
}
