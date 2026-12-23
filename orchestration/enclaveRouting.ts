/**
 * CleanImage Secure Enclave Workload Router
 * Routes high-sensitivity VIP/Medical/Defamation workloads to measured TEE/enclave boundaries.
 */
import { enclaveAdapter, type EnclaveAttestationQuote } from '../pqc/hsm/enclave.adapter.ts';
import type { NicheCategory } from '../core/types.ts';

export interface EnclaveRouteDecision {
  readonly route: 'hardware-tee' | 'measured-software-enclave' | 'standard-isolated';
  readonly sensitivity: 'standard' | 'elevated' | 'sovereign';
  readonly attestation: EnclaveAttestationQuote;
}

const SOVEREIGN_NICHES: ReadonlySet<NicheCategory> = new Set([
  'medical_practices',
  'government_officials',
  'sports_personalities',
  'public_figures',
]);

export function routeToSecureEnclave(workloadId: string, niche?: NicheCategory): EnclaveRouteDecision {
  const attestation = enclaveAdapter.generateAttestationQuote(workloadId);
  const sensitivity: EnclaveRouteDecision['sensitivity'] =
    niche && SOVEREIGN_NICHES.has(niche) ? 'sovereign' : niche === 'corporations' ? 'elevated' : 'standard';
  const route: EnclaveRouteDecision['route'] = attestation.hardwareBacked
    ? 'hardware-tee'
    : sensitivity === 'sovereign'
      ? 'measured-software-enclave'
      : 'standard-isolated';
  return { route, sensitivity, attestation };
}
