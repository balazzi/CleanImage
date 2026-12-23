import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const grokProvider = new SecureTransportProvider({
  name: 'grok',
  transportProfile: 'xAI Secure Enclave + PQC Hybrid Transport',
  supportsHardwareAttestation: true,
  defaultModel: 'grok-3',
  envApiKey: 'XAI_GROK_API_KEY',
  endpointUrl: 'https://api.x.ai/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
