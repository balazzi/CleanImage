import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const puterProvider = new SecureTransportProvider({
  name: 'puter',
  transportProfile: 'Puter.js Browser WebCrypto + PQC Bridge',
  supportsHardwareAttestation: false,
  defaultModel: 'puter-default',
  envApiKey: 'PUTER_APP_TOKEN',
  apiStyle: 'custom',
});
