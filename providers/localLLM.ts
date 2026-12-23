import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const localLlmProvider = new SecureTransportProvider({
  name: 'localLLM',
  transportProfile: 'Local Ollama/LM Studio + Memory Zeroization Guard',
  supportsHardwareAttestation: true,
  defaultModel: 'cleanimage-local-sovereign',
  endpointUrl: `${process.env.LOCAL_LLM_ENDPOINT || 'http://127.0.0.1:1234'}/v1/chat/completions`,
  apiStyle: 'ollama',
});
