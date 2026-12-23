-- ============================================================================
-- CleanImage Production PostgreSQL / Supabase Schema with Row-Level Security
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS public.reputation_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID NOT NULL,
  entity_name TEXT NOT NULL,
  niche TEXT NOT NULL CHECK (
    niche IN (
      'restaurants','medical_practices','small_businesses','b2b','home_services',
      'professionals','government_officials','corporations','sports_personalities','public_figures'
    )
  ),
  authority_score NUMERIC(5,2) NOT NULL DEFAULT 85.00,
  pqc_public_key_sha3 TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.monitored_mentions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  profile_id UUID NOT NULL REFERENCES public.reputation_profiles(id) ON DELETE CASCADE,
  source TEXT NOT NULL,
  author_handle TEXT,
  rating SMALLINT CHECK (rating BETWEEN 1 AND 5),
  sanitized_content TEXT NOT NULL,
  sentiment_score NUMERIC(4,2),
  defamation_risk NUMERIC(4,2),
  bot_probability NUMERIC(4,2),
  drafted_response TEXT,
  audit_verdict_signature TEXT,
  status TEXT NOT NULL DEFAULT 'detected',
  detected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.restoration_campaigns (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  profile_id UUID NOT NULL REFERENCES public.reputation_profiles(id) ON DELETE CASCADE,
  objective TEXT NOT NULL,
  baseline_score NUMERIC(5,2) NOT NULL,
  current_score NUMERIC(5,2) NOT NULL,
  target_score NUMERIC(5,2) NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  actions JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.security_audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id TEXT NOT NULL,
  event_category TEXT NOT NULL,
  severity TEXT NOT NULL,
  summary TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id UUID NOT NULL,
  tier_id TEXT NOT NULL CHECK (tier_id IN ('starter','executive','enterprise','vip')),
  billing_cycle TEXT NOT NULL CHECK (billing_cycle IN ('monthly','annual')),
  stripe_customer_id TEXT,
  stripe_subscription_id TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enable Row-Level Security (Zero-Trust Tenant Isolation)
ALTER TABLE public.reputation_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.monitored_mentions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.restoration_campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscriptions ENABLE ROW LEVEL SECURITY;

CREATE POLICY "tenant_own_profiles" ON public.reputation_profiles
  FOR ALL USING (auth.uid() = owner_id);

CREATE POLICY "tenant_own_subscriptions" ON public.subscriptions
  FOR ALL USING (auth.uid() = owner_id);
