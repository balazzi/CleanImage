import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const vercelProvider = new SecureTransportProvider({
  name: 'vercel',
  transportProfile: 'Vercel AI Edge Encryption + PQC Hybrid',
  supportsHardwareAttestation: false,
  defaultModel: 'vercel-edge-v1',
  envApiKey: 'VERCEL_AI_API_KEY',
  endpointUrl: 'https://api.vercel.ai/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
