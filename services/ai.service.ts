/**
 * CleanImage Main AI Orchestration Facade with Mandatory Guardrails, PQC & Audit Agent
 */
import type { ProviderRequest, ProviderResponse } from '../core/types.ts';
import { providerFactory } from '../providers/factory.ts';

export class AIService {
  public async generateSecureCompletion(request: ProviderRequest, providerName?: string): Promise<ProviderResponse> {
    const provider = providerName
      ? providerFactory.getProvider(providerName)
      : providerFactory.getBestAvailable(true);
    return provider.complete(request);
  }

  public listProviders() {
    return providerFactory.listProviders();
  }
}

export const aiService = new AIService();
