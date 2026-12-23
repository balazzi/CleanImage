import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const deepseekProvider = new SecureTransportProvider({
  name: 'deepseek',
  transportProfile: 'PQC Hybrid Handshake + Zero-Retention Guard',
  supportsHardwareAttestation: false,
  defaultModel: 'deepseek-reasoner',
  envApiKey: 'DEEPSEEK_API_KEY',
  endpointUrl: 'https://api.deepseek.com/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
