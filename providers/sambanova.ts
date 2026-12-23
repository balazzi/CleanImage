import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const sambanovaProvider = new SecureTransportProvider({
  name: 'sambanova',
  transportProfile: 'SambaNova Hardware Root-of-Trust + PQC TLS 1.3',
  supportsHardwareAttestation: true,
  defaultModel: 'Meta-Llama-3.3-70B-Instruct',
  envApiKey: 'SAMBANOVA_API_KEY',
  endpointUrl: 'https://api.sambanova.ai/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
