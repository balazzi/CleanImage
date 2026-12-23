import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const amazonProvider = new SecureTransportProvider({
  name: 'amazon',
  transportProfile: 'AWS Bedrock + Nitro Enclave Cryptographic Attestation',
  supportsHardwareAttestation: true,
  defaultModel: 'amazon.nova-pro-v1:0',
  envApiKey: 'AWS_ACCESS_KEY_ID',
  apiStyle: 'custom',
});
