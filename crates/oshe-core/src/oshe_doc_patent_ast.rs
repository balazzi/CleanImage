//! Structural Patent & Technical Document AST Fingerprinter & Similarity Guard

use std::collections::BTreeSet;

pub struct PatentDocAstVault;

impl PatentDocAstVault {
    /// Extracts canonical 3-shingle token hashes from patent/technical prose
    pub fn shingle_hashes(doc: &str) -> BTreeSet<u64> {
        let tokens: Vec<String> = doc
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| s.len() >= 2)
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let mut set = BTreeSet::new();
        if tokens.len() < 3 {
            for t in &tokens {
                set.insert(Self::hash_str(t));
            }
            return set;
        }
        for w in tokens.windows(3) {
            let combined = format!("{}:{}:{}", w[0], w[1], w[2]);
            set.insert(Self::hash_str(&combined));
        }
        set
    }

    fn hash_str(s: &str) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in s.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    /// Computes Jaccard structural similarity in [0.0, 1.0] for IP leakage detection
    pub fn jaccard_similarity(doc_a: &str, doc_b: &str) -> f64 {
        let a = Self::shingle_hashes(doc_a);
        let b = Self::shingle_hashes(doc_b);
        if a.is_empty() && b.is_empty() {
            return 1.0;
        }
        let inter = a.intersection(&b).count() as f64;
        let union = a.union(&b).count() as f64;
        if union == 0.0 {
            0.0
        } else {
            inter / union
        }
    }
}
