/**
 * CleanImage Secure Provider Factory with Cryptographic Registry Attestation
 * Vendor-neutral router supporting all 17 PQC-wrapped providers with automatic sovereign fallback.
 */
import type { AISecurityProvider } from '../core/interfaces.ts';
import { VerifiedRegistry } from '../core/registry.ts';
import { ProviderError } from '../core/errors.ts';
import { openaiProvider } from './openai.ts';
import { anthropicProvider } from './anthropic.ts';
import { googleProvider } from './google.ts';
import { azureProvider } from './azure.ts';
import { grokProvider } from './grok.ts';
import { deepseekProvider } from './deepseek.ts';
import { llamaProvider } from './llama.ts';
import { kimiProvider } from './kimi.ts';
import { sambanovaProvider } from './sambanova.ts';
import { openrouterProvider } from './openrouter.ts';
import { vercelProvider } from './vercel.ts';
import { nvidiaProvider } from './nvidia.ts';
import { amazonProvider } from './amazon.ts';
import { puterProvider } from './puter.ts';
import { localLlmProvider } from './localLLM.ts';
import { langchainProvider } from './langchain.ts';
import { aimlProvider } from './aiml.ts';

const ALL_PROVIDERS: readonly AISecurityProvider[] = [
  openaiProvider,
  anthropicProvider,
  googleProvider,
  azureProvider,
  grokProvider,
  deepseekProvider,
  llamaProvider,
  kimiProvider,
  sambanovaProvider,
  openrouterProvider,
  vercelProvider,
  nvidiaProvider,
  amazonProvider,
  puterProvider,
  localLlmProvider,
  langchainProvider,
  aimlProvider,
];

export class SecureProviderFactory {
  private readonly registry = new VerifiedRegistry<AISecurityProvider>();

  constructor() {
    for (const provider of ALL_PROVIDERS) {
      this.registry.register(provider.name, provider, '1.0.0', 'ai-provider');
    }
  }

  public getProvider(name: string): AISecurityProvider {
    if (!this.registry.has(name)) {
      throw new ProviderError(name, `Unregistered or unattested AI provider: ${name}`);
    }
    return this.registry.get(name);
  }

  public getBestAvailable(preferHardwareAttested = true): AISecurityProvider {
    const candidates = ALL_PROVIDERS.filter((p) =>
      preferHardwareAttested ? p.supportsHardwareAttestation : true,
    );
    const configured = candidates.find((p) => p.isConfigured());
    if (configured) return configured;
    return this.getProvider('localLLM');
  }

  public listProviders() {
    return ALL_PROVIDERS.map((p) => ({
      name: p.name,
      defaultModel: p.defaultModel,
      transportProfile: p.transportProfile,
      supportsHardwareAttestation: p.supportsHardwareAttestation,
      configuredLive: p.isConfigured(),
      registryVerified: this.registry.verifyEntry(p.name),
    }));
  }
}

export const providerFactory = new SecureProviderFactory();
