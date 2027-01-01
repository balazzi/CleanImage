/**
 * CleanImage Deterministic Feature Flag Client (Rule Evaluation + 0..99 FNV-1a Rollout Bucketing)
 */
export interface FlagContext {
  readonly userId?: string;
  readonly email?: string;
  readonly plan?: string;
  readonly country?: string;
  readonly appVersion?: string;
}

export interface FlagRule {
  readonly attribute: keyof FlagContext;
  readonly operator: 'eq' | 'neq' | 'in' | 'gt' | 'lt';
  readonly value: unknown;
}

export interface FlagDefinition {
  readonly key: string;
  readonly enabled: boolean;
  readonly rules?: readonly FlagRule[] | null;
  readonly rollout?: number | null;
}

const FLAGS_CACHE: Record<string, FlagDefinition> = {};
let lastFetch = 0;
const TTL_MS = 60_000;

export function hashToBucket(userId: string, flagKey: string): number {
  const input = `${flagKey}:${userId}`;
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0) % 100;
}

export function matchesRule(attr: unknown, operator: FlagRule['operator'], expected: unknown): boolean {
  switch (operator) {
    case 'eq':
      return attr === expected;
    case 'neq':
      return attr !== expected;
    case 'in':
      return Array.isArray(expected) && expected.includes(attr);
    case 'gt':
      return Number(attr) > Number(expected);
    case 'lt':
      return Number(attr) < Number(expected);
    default:
      return false;
  }
}

async function fetchFlags(baseUrl = ''): Promise<Record<string, FlagDefinition>> {
  if (Date.now() - lastFetch < TTL_MS && Object.keys(FLAGS_CACHE).length > 0) {
    return FLAGS_CACHE;
  }
  const res = await fetch(`${baseUrl}/api/flags`);
  if (!res.ok) return FLAGS_CACHE;
  const flags = (await res.json()) as Record<string, FlagDefinition>;
  Object.assign(FLAGS_CACHE, flags);
  lastFetch = Date.now();
  return FLAGS_CACHE;
}

export function evaluateFlagDefinition(flag: FlagDefinition | undefined, ctx: FlagContext = {}): boolean {
  if (!flag || !flag.enabled) return false;
  if (Array.isArray(flag.rules)) {
    for (const rule of flag.rules) {
      const attr = ctx[rule.attribute];
      if (!matchesRule(attr, rule.operator, rule.value)) return false;
    }
  }
  if (typeof flag.rollout === 'number' && ctx.userId) {
    return hashToBucket(ctx.userId, flag.key) < flag.rollout;
  }
  return true;
}

export async function isEnabled(key: string, ctx: FlagContext = {}, baseUrl = ''): Promise<boolean> {
  const flags = await fetchFlags(baseUrl);
  return evaluateFlagDefinition(flags[key], ctx);
}
