//! Intuitionistic Heyting-Algebra Topos Subobject Classifier (Omega) Zero-Trust Access Engine

/// Heyting truth values on the Sierpinski / 4-stage verification lattice:
/// Bottom(0) < Unverified(1) < MfaPending(2) < SovereignTop(3)
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OmegaTruth {
    BottomDeny = 0,
    PartialContext = 1,
    StepUpRequired = 2,
    TopAllow = 3,
}

pub struct ToposAccessEngine;

impl ToposAccessEngine {
    /// Heyting meet (conjunction): a ∧ b = min(a, b)
    pub fn meet(a: OmegaTruth, b: OmegaTruth) -> OmegaTruth {
        a.min(b)
    }

    /// Heyting join (disjunction): a ∨ b = max(a, b)
    pub fn join(a: OmegaTruth, b: OmegaTruth) -> OmegaTruth {
        a.max(b)
    }

    /// Heyting implication (a => b): Top if a <= b else b
    pub fn implies(a: OmegaTruth, b: OmegaTruth) -> OmegaTruth {
        if a <= b {
            OmegaTruth::TopAllow
        } else {
            b
        }
    }

    /// Evaluates composite Zero-Trust access morphism across identity, device attestation & PQC
    pub fn evaluate_access(
        identity: OmegaTruth,
        device_attestation: OmegaTruth,
        pqc_session: OmegaTruth,
    ) -> OmegaTruth {
        Self::meet(Self::meet(identity, device_attestation), pqc_session)
    }
}
