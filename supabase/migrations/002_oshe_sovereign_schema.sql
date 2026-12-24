-- ============================================================================
-- CleanImage + OSHE v4.0 — Post-Quantum Ledger & Sheaf Cohomology State Schema
-- Strictly Enforces Row-Level Security (RLS) & Append-Only Telemetry Integrity
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Post-Quantum Licensing & Stripe Revenue Binding Table
CREATE TABLE IF NOT EXISTS public.sovereign_licenses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_email TEXT NOT NULL,
    stripe_subscription_id TEXT UNIQUE,
    tier_id TEXT NOT NULL DEFAULT 'starter',
    rlwe_license_vector TEXT NOT NULL,
    mlwe_public_commitment BYTEA,
    sheaf_stalk_state DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    betti_1_anomaly_score INTEGER NOT NULL DEFAULT 0,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Proprietary IP, Patent Vault & Non-Public Business Docs Table
CREATE TABLE IF NOT EXISTS public.sovereign_ip_vault (
    vault_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    classification TEXT NOT NULL CHECK (
        classification IN (
            'PATENT_DRAFT',
            'TRADE_SECRET',
            'COMPLIANCE_AUDIT',
            'FINANCIAL_CORE',
            'SOURCE_WEIGHTS'
        )
    ),
    title TEXT NOT NULL,
    ntt_encrypted_payload BYTEA NOT NULL,
    zk_ring_signature TEXT NOT NULL,
    lindblad_purity_index DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Global Swarm Sheaf Cohomology & Telemetry Consensus Log (Append-Only)
CREATE TABLE IF NOT EXISTS public.sovereign_telemetry_ledger (
    epoch_id BIGSERIAL PRIMARY KEY,
    node_target TEXT NOT NULL CHECK (
        node_target IN (
            'TAURI_DESKTOP',
            'CAPACITOR_IOS',
            'CAPACITOR_ANDROID',
            'CLOUDFLARE_EDGE',
            'PWA_CLIENT',
            'BARE_METAL_LINUX'
        )
    ),
    ising_ground_energy DOUBLE PRECISION NOT NULL,
    entropy_gen_rate DOUBLE PRECISION NOT NULL,
    sheaf_h1_residual DOUBLE PRECISION NOT NULL,
    chern_simons_winding BIGINT NOT NULL DEFAULT 0,
    ricci_surgery_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce Row-Level Security (Sole-Owner Zero-Trust Lock)
ALTER TABLE public.sovereign_licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sovereign_ip_vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sovereign_telemetry_ledger ENABLE ROW LEVEL SECURITY;

-- Service-Role Policies (No public anon read/write)
DROP POLICY IF EXISTS "Sole Owner Service Role Full Access Licenses" ON public.sovereign_licenses;
CREATE POLICY "Sole Owner Service Role Full Access Licenses"
    ON public.sovereign_licenses FOR ALL
    USING (auth.role() = 'service_role')
    WITH CHECK (auth.role() = 'service_role');

DROP POLICY IF EXISTS "Sole Owner Service Role Full Access IP Vault" ON public.sovereign_ip_vault;
CREATE POLICY "Sole Owner Service Role Full Access IP Vault"
    ON public.sovereign_ip_vault FOR ALL
    USING (auth.role() = 'service_role')
    WITH CHECK (auth.role() = 'service_role');

DROP POLICY IF EXISTS "Sole Owner Service Role Full Access Telemetry" ON public.sovereign_telemetry_ledger;
CREATE POLICY "Sole Owner Service Role Full Access Telemetry"
    ON public.sovereign_telemetry_ledger FOR ALL
    USING (auth.role() = 'service_role')
    WITH CHECK (auth.role() = 'service_role');

-- Append-Only Immutability Guard on Telemetry Ledger
CREATE OR REPLACE FUNCTION public.oshe_enforce_append_only_telemetry()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'OSHE_IMMUTABLE_LEDGER: UPDATE/DELETE forbidden on sovereign_telemetry_ledger';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_oshe_telemetry_append_only ON public.sovereign_telemetry_ledger;
CREATE TRIGGER trg_oshe_telemetry_append_only
    BEFORE UPDATE OR DELETE ON public.sovereign_telemetry_ledger
    FOR EACH ROW EXECUTE FUNCTION public.oshe_enforce_append_only_telemetry();
