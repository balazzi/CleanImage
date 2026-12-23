/**
 * CleanImage Adaptive Token-Bucket Rate Limiter (Memory-Bounded)
 * Dynamically tightens quotas when an actor triggers security warnings or bursts,
 * with bounded bucket cardinality (LRU eviction) to prevent memory-exhaustion DoS.
 */

interface BucketState {
  tokens: number;
  lastRefill: number;
  penaltyFactor: number;
  blockedCount: number;
}

export class AdaptiveRateLimiter {
  private readonly buckets = new Map<string, BucketState>();
  private readonly capacity: number;
  private readonly refillPerSecond: number;
  private readonly maxBuckets: number;

  constructor(capacity = 120, refillPerSecond = 8, maxBuckets = 10_000) {
    this.capacity = capacity;
    this.refillPerSecond = refillPerSecond;
    this.maxBuckets = maxBuckets;
  }

  public consume(actorKey: string, cost = 1): { allowed: boolean; remaining: number; retryAfterMs: number } {
    const now = Date.now();
    let state = this.buckets.get(actorKey);
    if (!state) {
      if (this.buckets.size >= this.maxBuckets) {
        // Evict oldest key (Map preserves insertion order) to prevent OOM DoS
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) this.buckets.delete(oldestKey);
      }
      state = { tokens: this.capacity, lastRefill: now, penaltyFactor: 1, blockedCount: 0 };
      this.buckets.set(actorKey, state);
    } else {
      // Refresh LRU position
      this.buckets.delete(actorKey);
      this.buckets.set(actorKey, state);
    }

    const elapsedSec = Math.max(0, (now - state.lastRefill) / 1000);
    const effectiveRate = this.refillPerSecond / state.penaltyFactor;
    state.tokens = Math.min(this.capacity, state.tokens + elapsedSec * effectiveRate);
    state.lastRefill = now;

    if (state.tokens >= cost) {
      state.tokens -= cost;
      return { allowed: true, remaining: Math.floor(state.tokens), retryAfterMs: 0 };
    }

    state.blockedCount++;
    state.penaltyFactor = Math.min(8, state.penaltyFactor * 1.25);
    const deficit = cost - state.tokens;
    const retryAfterMs = Math.ceil((deficit / Math.max(0.1, effectiveRate)) * 1000);
    return { allowed: false, remaining: 0, retryAfterMs };
  }

  public penalize(actorKey: string): void {
    const state = this.buckets.get(actorKey);
    if (state) {
      state.penaltyFactor = Math.min(10, state.penaltyFactor * 2);
      state.tokens = Math.max(0, state.tokens - 10);
    }
  }

  public getBucketCount(): number {
    return this.buckets.size;
  }

  public reset(): void {
    this.buckets.clear();
  }
}

export const adaptiveRateLimiter = new AdaptiveRateLimiter();
