//! Deterministic Integer-Cent Multi-Jurisdiction Tax, Store Commission & Royalty Split Ledger

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributionChannel {
    DirectStripeWeb,
    AppleSmallBusiness15,
    AppleStandard30,
    GooglePlay15,
    MicrosoftStore12,
}

#[derive(Clone, Debug)]
pub struct RevenueSplitSettlement {
    pub gross_cents: i64,
    pub tax_cents: i64,
    pub platform_fee_cents: i64,
    pub net_owner_cents: i64,
}

pub struct TaxRoyaltyLedger;

impl TaxRoyaltyLedger {
    /// Exact integer-cent settlement with zero floating-point rounding drift
    pub fn settle_invoice_cents(
        gross_cents: i64,
        tax_bps: i64,
        channel: DistributionChannel,
    ) -> RevenueSplitSettlement {
        let gross = gross_cents.max(0);
        let tax_cents = (gross * tax_bps.clamp(0, 3500)) / 10_000;
        let post_tax = (gross - tax_cents).max(0);

        let platform_fee_cents = match channel {
            DistributionChannel::DirectStripeWeb => (post_tax * 290) / 10_000 + 30.min(post_tax),
            DistributionChannel::AppleSmallBusiness15 => (post_tax * 1500) / 10_000,
            DistributionChannel::AppleStandard30 => (post_tax * 3000) / 10_000,
            DistributionChannel::GooglePlay15 => (post_tax * 1500) / 10_000,
            DistributionChannel::MicrosoftStore12 => (post_tax * 1200) / 10_000,
        };
        let net_owner_cents = (post_tax - platform_fee_cents).max(0);

        RevenueSplitSettlement {
            gross_cents: gross,
            tax_cents,
            platform_fee_cents,
            net_owner_cents,
        }
    }
}
