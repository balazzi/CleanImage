import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const aimlProvider = new SecureTransportProvider({
  name: 'aiml',
  transportProfile: 'AIML API + SHA3-256 / BLAKE3 Integrity Verification',
  supportsHardwareAttestation: false,
  defaultModel: 'aiml-enterprise-v1',
  envApiKey: 'AIML_API_KEY',
  endpointUrl: 'https://api.aimlapi.com/chat/completions',
  apiStyle: 'openai-compatible',
});
