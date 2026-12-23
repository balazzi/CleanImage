import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const azureProvider = new SecureTransportProvider({
  name: 'azure',
  transportProfile: 'Azure Confidential Computing + PQC TLS 1.3',
  supportsHardwareAttestation: true,
  defaultModel: 'gpt-4o-confidential',
  envApiKey: 'AZURE_OPENAI_API_KEY',
  endpointUrl: process.env.AZURE_OPENAI_ENDPOINT,
  apiStyle: 'openai-compatible',
});
