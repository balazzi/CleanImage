import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const openaiProvider = new SecureTransportProvider({
  name: 'openai',
  transportProfile: 'TLS 1.3 + X25519-ML-KEM-768 PQC Transport',
  supportsHardwareAttestation: false,
  defaultModel: 'gpt-4.1',
  envApiKey: 'OPENAI_API_KEY',
  endpointUrl: 'https://api.openai.com/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
