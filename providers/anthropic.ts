import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const anthropicProvider = new SecureTransportProvider({
  name: 'anthropic',
  transportProfile: 'Hardware-Attested TLS 1.3 + PQC Hybrid Channel',
  supportsHardwareAttestation: true,
  defaultModel: 'claude-sonnet-4',
  envApiKey: 'ANTHROPIC_API_KEY',
  endpointUrl: 'https://api.anthropic.com/v1/messages',
  apiStyle: 'anthropic',
});
