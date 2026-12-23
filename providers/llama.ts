import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const llamaProvider = new SecureTransportProvider({
  name: 'llama',
  transportProfile: 'Local Llama + Encrypted Memory Guard',
  supportsHardwareAttestation: true,
  defaultModel: 'llama-3.3-70b-instruct',
  endpointUrl: `${process.env.LLAMA_LOCAL_ENDPOINT || 'http://127.0.0.1:11434'}/v1/chat/completions`,
  apiStyle: 'ollama',
});
