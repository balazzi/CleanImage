import { SecureTransportProvider } from './secureTransport.wrapper.ts';

export const nvidiaProvider = new SecureTransportProvider({
  name: 'nvidia',
  transportProfile: 'NVIDIA NIM Confidential GPU TEE Attestation',
  supportsHardwareAttestation: true,
  defaultModel: 'nvidia/llama-3.1-nemotron-70b-instruct',
  envApiKey: 'NVIDIA_NIM_API_KEY',
  endpointUrl: 'https://integrate.api.nvidia.com/v1/chat/completions',
  apiStyle: 'openai-compatible',
});
