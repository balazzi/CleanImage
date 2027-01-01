/**
 * CleanImage Deterministic Supabase Schema Types
 * Synchronized with supabase/migrations/*.sql (verified by scripts/verify-sync.mjs).
 * Schema Fingerprint Marker: cleanimage-supabase-schema-v3
 */
export interface SupabaseOrderRow {
  readonly id: string;
  readonly user_id: string;
  readonly stripe_session_id: string | null;
  readonly amount_cents: number;
  readonly currency: string;
  readonly status: 'pending' | 'paid' | 'refunded' | 'failed';
  readonly created_at: string;
  readonly updated_at: string;
}

export interface SupabaseDsrRequestRow {
  readonly id: string;
  readonly user_id: string;
  readonly type: 'export' | 'delete' | 'rectify' | 'restrict';
  readonly status: 'pending' | 'processing' | 'completed' | 'rejected' | 'expired';
  readonly requested_at: string;
  readonly completed_at: string | null;
  readonly evidence_url: string | null;
  readonly rejection_reason: string | null;
}

export interface SupabaseFeatureFlagRow {
  readonly key: string;
  readonly enabled: boolean;
  readonly rules: unknown;
  readonly rollout: number | null;
  readonly updated_at: string;
  readonly updated_by: string | null;
}

export interface SupabaseBugBountyReportRow {
  readonly id: string;
  readonly external_id: string | null;
  readonly reporter_email: string;
  readonly title: string;
  readonly description: string;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | null;
  readonly status: 'new' | 'triaged' | 'duplicate' | 'accepted' | 'rejected' | 'fixed' | 'paid';
  readonly sla_deadline: string | null;
  readonly created_at: string;
}
