import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const kimiProvider = new SecureTransportProvider({
  name: 'kimi',
  transportProfile: 'Moonshot Secure PQC Channel',
  supportsHardwareAttestation: false,
  defaultModel: 'moonshot-v1-128k',
  envApiKey: 'KIMI_API_KEY',
  endpointUrl: 'https://api.moonshot.cn/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
