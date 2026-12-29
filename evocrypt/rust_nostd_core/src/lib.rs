#![cfg_attr(not(any(test, feature = "std")), no_std)]

#[cfg(all(not(test), not(feature = "std")))]
#[panic_handler]
fn evocrypt_panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

pub mod keccak_xof;
pub mod mlkem768;
pub mod mldsa65;
pub mod siphash_xdp;
pub mod ntt_simd;
pub mod jni_android;

pub mod kernel {
    pub const Q: u16 = 3329;
    pub const N: usize = 256;
    pub const K_RANK: usize = 4;
    pub const INV_128: u16 = 3303;

    pub const ZETAS: [u16; 128] = [
        1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
        296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
        289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
        2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
        17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
        1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
        1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
        2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
    ];

    #[inline(always)]
    pub const fn ct_select_u16(cond: u16, a: u16, b: u16) -> u16 {
        let mask = (cond & 1).wrapping_neg();
        (a & mask) | (b & !mask)
    }

    #[inline(always)]
    pub const fn ct_eq_u16(a: u16, b: u16) -> u16 {
        let diff = (a ^ b) as u32;
        let nz = (diff | diff.wrapping_neg()) >> 31;
        (nz ^ 1) as u16
    }

    #[inline(always)]
    pub const fn ct_ge_u16(a: u16, b: u16) -> u16 {
        // Branchless a >= b for u16 inputs
        let diff = (a as u32).wrapping_sub(b as u32);
        ((diff >> 31) ^ 1) as u16
    }

    #[inline(always)]
    pub const fn barrett_reduce(x: u32) -> u16 {
        let q_est = ((x as u64 * 20158) >> 26) as u32;
        let r = x.wrapping_sub(q_est.wrapping_mul(Q as u32)) as u16;
        ct_select_u16(ct_ge_u16(r, Q), r.wrapping_sub(Q), r)
    }

    #[inline(always)]
    pub const fn mod_add(a: u16, b: u16) -> u16 {
        let s = a.wrapping_add(b);
        ct_select_u16(ct_ge_u16(s, Q), s.wrapping_sub(Q), s)
    }

    #[inline(always)]
    pub const fn mod_sub(a: u16, b: u16) -> u16 {
        let d = a.wrapping_add(Q).wrapping_sub(b);
        ct_select_u16(ct_ge_u16(d, Q), d.wrapping_sub(Q), d)
    }

    #[inline(always)]
    pub const fn mod_mul(a: u16, b: u16) -> u16 {
        barrett_reduce((a as u32) * (b as u32))
    }

    pub const fn mod_pow(mut base: u16, mut exp: u16) -> u16 {
        let mut result: u16 = 1;
        let mut i = 0;
        while i < 12 {
            let bit = exp & 1;
            result = ct_select_u16(bit, mod_mul(result, base), result);
            base = mod_mul(base, base);
            exp >>= 1;
            i += 1;
        }
        result
    }

    #[inline(always)]
    pub const fn mod_inv(a: u16) -> u16 {
        mod_pow(a, Q - 2)
    }

    pub fn ntt_forward(poly: &mut [u16; N]) {
        let mut k: usize = 1;
        let mut len: usize = 128;
        while len >= 2 {
            let mut start: usize = 0;
            while start < N {
                let zeta = ZETAS[k];
                k += 1;
                let mut j = start;
                while j < start + len {
                    let t = mod_mul(zeta, poly[j + len]);
                    poly[j + len] = mod_sub(poly[j], t);
                    poly[j] = mod_add(poly[j], t);
                    j += 1;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    pub fn ntt_inverse(poly: &mut [u16; N]) {
        let mut k: usize = 127;
        let mut len: usize = 2;
        while len <= 128 {
            let mut start: usize = 0;
            while start < N {
                let zeta = ZETAS[k];
                k = k.wrapping_sub(1);
                let mut j = start;
                while j < start + len {
                    let t = poly[j];
                    poly[j] = mod_add(t, poly[j + len]);
                    poly[j + len] = mod_mul(zeta, mod_sub(poly[j + len], t));
                    j += 1;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let mut i = 0;
        while i < N {
            poly[i] = mod_mul(poly[i], INV_128);
            i += 1;
        }
    }

    #[repr(C)]
    pub struct EvoCryptBareMetalState {
        pub s_vec: [[u16; N]; K_RANK],
        pub p_vec: [[u16; N]; K_RANK],
        pub anchor: [[u16; N]; K_RANK],
        pub parity_p0: [u16; N],
        pub parity_p1: [u16; N],
        pub epoch: u64,
        pub healed_faults_total: u32,
        pub compliance_locked: bool,
    }

    impl EvoCryptBareMetalState {
        pub fn new(
            s_init: [[u16; N]; K_RANK],
            p_init: [[u16; N]; K_RANK],
            anchor_init: [[u16; N]; K_RANK],
        ) -> Self {
            let mut state = Self {
                s_vec: s_init,
                p_vec: p_init,
                anchor: anchor_init,
                parity_p0: [0u16; N],
                parity_p1: [0u16; N],
                epoch: 0,
                healed_faults_total: 0,
                compliance_locked: false,
            };
            state.recompute_parities();
            state
        }

        pub fn recompute_parities(&mut self) {
            for j in 0..N {
                let mut acc0: u16 = 0;
                let mut acc1: u16 = 0;
                for i in 0..K_RANK {
                    let w = (i as u16) + 2;
                    let val = self.s_vec[i][j];
                    acc0 = mod_add(acc0, val);
                    acc1 = mod_add(acc1, mod_mul(w, val));
                }
                self.parity_p0[j] = acc0;
                self.parity_p1[j] = acc1;
            }
        }

        /// Constant-time GF(3329) syndrome healer: heals data shards s_vec[0..k] AND parity_p0/p1.
        pub fn verify_and_heal_constant_time(&mut self) -> (u32, bool) {
            let mut healed_count: u32 = 0;
            for j in 0..N {
                let mut cur_p0: u16 = 0;
                let mut cur_p1: u16 = 0;
                for i in 0..K_RANK {
                    let w = (i as u16) + 2;
                    let val = self.s_vec[i][j];
                    cur_p0 = mod_add(cur_p0, val);
                    cur_p1 = mod_add(cur_p1, mod_mul(w, val));
                }
                let s0 = mod_sub(cur_p0, self.parity_p0[j]);
                let s1 = mod_sub(cur_p1, self.parity_p1[j]);

                let s0_zero = ct_eq_u16(s0, 0);
                let s1_zero = ct_eq_u16(s1, 0);

                // Case A: Fault in parity_p1 only (s0 == 0 && s1 != 0)
                let fix_p1 = s0_zero & (1 ^ s1_zero);
                self.parity_p1[j] = ct_select_u16(fix_p1, mod_add(self.parity_p1[j], s1), self.parity_p1[j]);
                healed_count += fix_p1 as u32;

                // Case B: Fault in parity_p0 only (s0 != 0 && s1 == 0)
                let fix_p0 = (1 ^ s0_zero) & s1_zero;
                self.parity_p0[j] = ct_select_u16(fix_p0, mod_add(self.parity_p0[j], s0), self.parity_p0[j]);
                healed_count += fix_p0 as u32;

                // Case C: Fault in data shard (s0 != 0 && s1 != 0)
                let data_fault = (1 ^ s0_zero) & (1 ^ s1_zero);
                let s0_inv = mod_inv(ct_select_u16(data_fault, s0, 1));
                let inferred_w = mod_mul(s1, s0_inv);
                for shard in 0..K_RANK {
                    let hit = data_fault & ct_eq_u16(inferred_w, (shard as u16) + 2);
                    let fixed = mod_sub(self.s_vec[shard][j], s0);
                    self.s_vec[shard][j] = ct_select_u16(hit, fixed, self.s_vec[shard][j]);
                    healed_count += hit as u32;
                }
            }

            // Dual-syndrome post-heal gate (verifies BOTH p0 and p1!)
            let mut residual: u16 = 0;
            for j in 0..N {
                let mut c0: u16 = 0;
                let mut c1: u16 = 0;
                for i in 0..K_RANK {
                    let w = (i as u16) + 2;
                    c0 = mod_add(c0, self.s_vec[i][j]);
                    c1 = mod_add(c1, mod_mul(w, self.s_vec[i][j]));
                }
                residual |= mod_sub(c0, self.parity_p0[j]) | mod_sub(c1, self.parity_p1[j]);
            }
            self.healed_faults_total += healed_count;
            let clean = residual == 0;
            if !clean {
                self.compliance_locked = true;
            }
            (healed_count, clean)
        }
    }
}

pub mod ffi {
    use crate::kernel::*;

    /// Real C-ABI Self-Test: Verifies Forward+Inverse NTT identity AND Data+Parity Syndrome Healing.
    #[no_mangle]
    pub extern "C" fn evocrypt_rust_nostd_selftest() -> u32 {
        let mut poly = [0u16; N];
        let mut orig = [0u16; N];
        for i in 0..N {
            let v = ((i as u16 * 73) + 19) % Q;
            poly[i] = v;
            orig[i] = v;
        }
        ntt_forward(&mut poly);
        ntt_inverse(&mut poly);
        for i in 0..N {
            if poly[i] != orig[i] {
                return 1; // NTT roundtrip failure
            }
        }

        // Verify data shard + parity shard fault auto-healing
        let mut state = EvoCryptBareMetalState::new([[17u16; N]; K_RANK], [[5u16; N]; K_RANK], [[3u16; N]; K_RANK]);
        state.s_vec[2][42] = mod_add(state.s_vec[2][42], 1234);
        state.parity_p1[99] = mod_add(state.parity_p1[99], 777);
        let (healed, clean) = state.verify_and_heal_constant_time();
        if healed != 2 || !clean || state.s_vec[2][42] != 17 {
            return 2; // Syndrome healing failure
        }
        0
    }

    /// C-ABI Entrypoint for Swift (iOS/macOS), Tauri, Python ctypes, and WASM.
    #[no_mangle]
    pub extern "C" fn evocrypt_ffi_ratchet_and_mask(
        seed_ptr: *const u8,
        seed_len: usize,
        epoch: u64,
        injected_fault_shard: u32,
        injected_fault_delta: u16,
        out_key32_ptr: *mut u8,
        out_healed_count_ptr: *mut u32,
    ) -> u32 {
        if seed_ptr.is_null() || out_key32_ptr.is_null() || out_healed_count_ptr.is_null() || seed_len < 32 {
            return 0xFF01;
        }
        let seed = unsafe { core::slice::from_raw_parts(seed_ptr, 32) };
        let out_key = unsafe { core::slice::from_raw_parts_mut(out_key32_ptr, 32) };

        let mut s_init = [[0u16; N]; K_RANK];
        let mut p_init = [[0u16; N]; K_RANK];
        let mut a_init = [[0u16; N]; K_RANK];
        let ep_lo = (epoch & 0xFFFF) as u16;
        for i in 0..K_RANK {
            for j in 0..N {
                let b0 = seed[(i * 7 + j) & 31] as u16;
                let b1 = seed[(i * 13 + j * 3 + 5) & 31] as u16;
                s_init[i][j] = barrett_reduce((b0 as u32 * 53) + (j as u32 * 17) + ep_lo as u32);
                p_init[i][j] = barrett_reduce((b1 as u32 * 97) + (i as u32 * 41));
                a_init[i][j] = barrett_reduce(((b0 ^ b1) as u32) * 29 + (j as u32));
            }
        }
        let mut state = EvoCryptBareMetalState::new(s_init, p_init, a_init);
        if (injected_fault_shard as usize) < K_RANK && injected_fault_delta > 0 {
            let sh = injected_fault_shard as usize;
            state.s_vec[sh][42] = mod_add(state.s_vec[sh][42], injected_fault_delta % Q);
        }

        let (healed, clean) = state.verify_and_heal_constant_time();
        if !clean {
            return 0xFF02;
        }
        ntt_forward(&mut state.s_vec[0]);
        for k in 0..32 {
            let mixed = mod_add(mod_mul(state.s_vec[0][k * 8], ZETAS[(k * 3) & 127]), state.p_vec[(k + 1) & 3][k * 8 + 1]);
            out_key[k] = ((mixed & 0xFF) as u8) ^ seed[k];
        }
        unsafe { *out_healed_count_ptr = healed };
        0
    }
}

#[cfg(test)]
mod tests {
    use super::ffi::evocrypt_rust_nostd_selftest;
    #[test]
    fn verify_nostd_ntt_and_dual_syndrome_heal() {
        assert_eq!(evocrypt_rust_nostd_selftest(), 0);
    }
}
