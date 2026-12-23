/**
 * CleanImage PWA Security Module (WebAuthn Passkeys + WebCrypto SubtleCrypto)
 */
import { randomBase64Url } from '../../utils/secureRandom.ts';

export interface WebAuthnRegistrationChallenge {
  readonly challenge: string;
  readonly rp: { readonly name: string; readonly id: string };
  readonly pubKeyCredParams: readonly { readonly type: 'public-key'; readonly alg: number }[];
  readonly authenticatorSelection: {
    readonly residentKey: 'preferred';
    readonly userVerification: 'required';
  };
  readonly timeout: number;
}

export function createWebAuthnChallenge(rpId = 'localhost'): WebAuthnRegistrationChallenge {
  return {
    challenge: randomBase64Url(32),
    rp: { name: 'CleanImageOS', id: rpId },
    pubKeyCredParams: [
      { type: 'public-key', alg: -8 },  // EdDSA
      { type: 'public-key', alg: -7 },  // ES256
      { type: 'public-key', alg: -257 }, // RS256 fallback
    ],
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required',
    },
    timeout: 60_000,
  };
}
