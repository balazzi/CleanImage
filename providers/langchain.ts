import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const langchainProvider = new SecureTransportProvider({
  name: 'langchain',
  transportProfile: 'Zero-Dep Secure Chaining Adapter + Audit Gating',
  supportsHardwareAttestation: false,
  defaultModel: 'secure-chain-v1',
  endpointUrl: process.env.LANGCHAIN_ENDPOINT,
  apiStyle: 'custom',
});
