import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const openrouterProvider = new SecureTransportProvider({
  name: 'openrouter',
  transportProfile: 'OpenRouter Multi-Model PQC Routing',
  supportsHardwareAttestation: false,
  defaultModel: 'openrouter/auto',
  envApiKey: 'OPENROUTER_API_KEY',
  endpointUrl: 'https://openrouter.ai/api/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
