import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const googleProvider = new SecureTransportProvider({
  name: 'google',
  transportProfile: 'Post-Quantum TLS 1.3 (X25519MLKEM768)',
  supportsHardwareAttestation: true,
  defaultModel: 'gemini-2.5-pro',
  envApiKey: 'GOOGLE_AI_API_KEY',
  endpointUrl: 'https://generativelanguage.googleapis.com/v1beta/models',
  apiStyle: 'google-gemini',
});
