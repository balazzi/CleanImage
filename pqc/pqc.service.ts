/**
 * CleanImage Main Post-Quantum Cryptography (PQC) Facade Service
 */
import type { PQCProvider } from '../core/interfaces.ts';
import type { KEMEncapsulationResult, QuantumAlgorithmFamily, QuantumResistantKeyPair } from '../core/types.ts';
import { pqcRegistry } from './registry.ts';
import { performAuthenticatedHybridHandshake } from './hybrid/hybridHandshake.ts';
import { getTls13PqcPolicy } from './tls/tls13_pqc.ts';
import { probeOQSProvider } from './tls/oqsProvider.adapter.ts';
import { pkcs11Adapter } from './hsm/pkcs11.adapter.ts';
import { enclaveAdapter } from './hsm/enclave.adapter.ts';
import { ssuoeBridgeService } from '../services/ssuoeBridge.service.ts';

export class PQCService implements PQCProvider {
  public readonly defaultKem: QuantumAlgorithmFamily = 'ML-KEM-768';
  public readonly defaultSignature: QuantumAlgorithmFamily = 'ML-DSA-65';

  public generateKeyPair(algorithm: QuantumAlgorithmFamily): QuantumResistantKeyPair {
    if (pqcRegistry.isKem(algorithm)) {
      return pqcRegistry.getKem(algorithm).generateKeyPair();
    }
    return pqcRegistry.getSignature(algorithm).generateKeyPair();
  }

  public encapsulate(algorithm: QuantumAlgorithmFamily, publicKey: Uint8Array): KEMEncapsulationResult {
    return pqcRegistry.getKem(algorithm).encapsulate(publicKey);
  }

  public decapsulate(algorithm: QuantumAlgorithmFamily, ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
    return pqcRegistry.getKem(algorithm).decapsulate(ciphertext, secretKey);
  }

  public sign(algorithm: QuantumAlgorithmFamily, message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    return pqcRegistry.getSignature(algorithm).sign(message, secretKey);
  }

  public verify(
    algorithm: QuantumAlgorithmFamily,
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): boolean {
    return pqcRegistry.getSignature(algorithm).verify(message, signature, publicKey);
  }

  public hybridHandshake(protocolLabel?: string) {
    return performAuthenticatedHybridHandshake(protocolLabel);
  }

  public verifyNativeRustSuite() {
    return {
      mlKem1024: ssuoeBridgeService.runNativeMlKem1024Exchange(),
      mlDsa87Shamir: ssuoeBridgeService.runNativeMlDsa87Proof('cleanimage-os', 'pqc-service'),
      ringBuffer: ssuoeBridgeService.runNativeRingBufferProof('cleanimage-os', 24),
    };
  }

  public getSystemPosture() {
    const ssuoe = ssuoeBridgeService.getStatus();
    return {
      defaultKem: this.defaultKem,
      defaultSignature: this.defaultSignature,
      algorithmsCount: pqcRegistry.listAll().length,
      tlsPolicy: getTls13PqcPolicy(),
      oqsStatus: probeOQSProvider(),
      hsmStatus: pkcs11Adapter.getStatus(),
      enclavePlatform: enclaveAdapter.detectPlatform(),
      ssuoeNative: {
        cliBinaryAvailable: ssuoe.cliBinaryAvailable,
        cliBinaryMode: ssuoe.cliBinaryMode,
        cAbiSharedLibAvailable: ssuoe.artifacts.cAbiSharedLibAvailable,
        cAbiStaticLibAvailable: ssuoe.artifacts.cAbiStaticLibAvailable,
        complianceArtifactsIndexed: ssuoe.artifacts.complianceArtifactsIndexed,
        algorithms: ssuoe.algorithms,
      },
    };
  }
}

export const pqcService = new PQCService();
