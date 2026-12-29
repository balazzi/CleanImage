//! EvoCrypt v2.0 Zero-Dependency Hardware Silicon Attestation (TPM 2.0 + AMD SEV-SNP)
//! Strictly zero external crates; compiles and runs unit tests on Windows, macOS, and Linux.

use std::io;

// ==================== 1. TCG TPM 2.0 WIRE PROTOCOL (/dev/tpmrm0) ====================
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
pub const TPM_ALG_SHA256: u16 = 0x000B;

/// Builds a 20-byte big-endian `TPM2_PCR_Read` command selecting SHA-256 PCRs via `pcr_mask`.
/// Example: `pcr_mask = [0xFF, 0x00, 0x00]` reads PCR0..PCR7.
pub fn build_tpm2_pcr_read_cmd(pcr_mask: [u8; 3]) -> [u8; 20] {
    let mut cmd = [0u8; 20];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&20u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_PCR_READ.to_be_bytes());
    cmd[10..14].copy_from_slice(&1u32.to_be_bytes()); // TPML_PCR_SELECTION.count = 1
    cmd[14..16].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd[16] = 3; // sizeofSelect = 3 bytes (24 PCRs)
    cmd[17..20].copy_from_slice(&pcr_mask);
    cmd
}

/// Parses a `TPM2_PCR_Read` response buffer and extracts all 32-byte SHA-256 PCR digests.
pub fn parse_tpm2_pcr_read_resp(resp: &[u8]) -> Result<(u32, Vec<[u8; 32]>), &'static str> {
    if resp.len() < 18 {
        return Err("TPM2_RESP_TOO_SHORT");
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err("TPM2_NON_ZERO_RESPONSE_CODE");
    }
    let update_ctr = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
    let sel_count = u32::from_be_bytes([resp[14], resp[15], resp[16], resp[17]]) as usize;

    let mut pos = 18usize;
    for _ in 0..sel_count {
        if pos + 3 > resp.len() {
            return Err("TPM2_TRUNCATED_SELECTION");
        }
        let sz = resp[pos + 2] as usize;
        pos += 3 + sz;
    }
    if pos + 4 > resp.len() {
        return Err("TPM2_TRUNCATED_DIGEST_COUNT");
    }
    let digest_count = u32::from_be_bytes([resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]]) as usize;
    pos += 4;

    let mut digests = Vec::with_capacity(digest_count);
    for _ in 0..digest_count {
        if pos + 2 > resp.len() {
            return Err("TPM2_TRUNCATED_DIGEST_HDR");
        }
        let dlen = u16::from_be_bytes([resp[pos], resp[pos + 1]]) as usize;
        pos += 2;
        if dlen != 32 || pos + 32 > resp.len() {
            return Err("TPM2_INVALID_SHA256_DIGEST");
        }
        let mut d = [0u8; 32];
        d.copy_from_slice(&resp[pos..pos + 32]);
        digests.push(d);
        pos += 32;
    }
    Ok((update_ctr, digests))
}

#[cfg(target_os = "linux")]
pub fn read_linux_tpm2_pcrs(pcr_mask: [u8; 3]) -> io::Result<(u32, Vec<[u8; 32]>)> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};

    let mut dev = OpenOptions::new().read(true).write(true).open("/dev/tpmrm0")?;
    let cmd = build_tpm2_pcr_read_cmd(pcr_mask);
    dev.write_all(&cmd)?;
    let mut resp = [0u8; 4096];
    let n = dev.read(&mut resp)?;
    parse_tpm2_pcr_read_resp(&resp[..n]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

// ==================== 2. AMD SEV-SNP ATTESTATION (/dev/sev-guest) ====================
pub const SEV_SNP_REPORT_LEN: usize = 1184;
pub const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;
pub const SNP_GET_REPORT_IOCTL: u64 = 0xC020_5300; // _IOWR('S', 0, sizeof(snp_guest_request_ioctl)=32)

#[derive(Debug, Clone)]
pub struct SevSnpParsedReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub sig_algo: u32,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    pub signature: [u8; 512],
}

/// Parses and validates local invariants on a 1,184-byte AMD SEV-SNP Attestation Report.
/// Note: Full cryptographic verification of `signature` (ECDSA P-384) against the AMD
/// ARK -> ASK -> VCEK certificate chain is performed by the remote Relying Party.
pub fn parse_and_verify_sevsnp_report(
    report: &[u8],
    expected_nonce_64: &[u8; 64],
    forbid_debug: bool,
) -> Result<SevSnpParsedReport, &'static str> {
    if report.len() < SEV_SNP_REPORT_LEN {
        return Err("SEVSNP_REPORT_TOO_SHORT");
    }
    let version = u32::from_le_bytes([report[0], report[1], report[2], report[3]]);
    let guest_svn = u32::from_le_bytes([report[4], report[5], report[6], report[7]]);
    let policy = u64::from_le_bytes([
        report[8], report[9], report[10], report[11],
        report[12], report[13], report[14], report[15],
    ]);
    let vmpl = u32::from_le_bytes([report[0x30], report[0x31], report[0x32], report[0x33]]);
    let sig_algo = u32::from_le_bytes([report[0x34], report[0x35], report[0x36], report[0x37]]);

    if version < 2 {
        return Err("SEVSNP_UNSUPPORTED_REPORT_VERSION");
    }
    if forbid_debug && (policy & SEV_SNP_POLICY_DEBUG_BIT) != 0 {
        return Err("SEVSNP_DEBUG_POLICY_FORBIDDEN");
    }

    let mut report_data = [0u8; 64];
    report_data.copy_from_slice(&report[0x50..0x90]);
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= report_data[i] ^ expected_nonce_64[i];
    }
    if diff != 0 {
        return Err("SEVSNP_NONCE_BINDING_MISMATCH");
    }

    let mut measurement = [0u8; 48];
    measurement.copy_from_slice(&report[0x90..0xC0]);
    let mut chip_id = [0u8; 64];
    chip_id.copy_from_slice(&report[0x1A0..0x1E0]);
    let mut signature = [0u8; 512];
    signature.copy_from_slice(&report[0x2A0..0x4A0]);

    Ok(SevSnpParsedReport {
        version, guest_svn, policy, vmpl, sig_algo, report_data, measurement, chip_id, signature,
    })
}

#[cfg(target_os = "linux")]
pub fn fetch_linux_sevsnp_report(nonce_64: &[u8; 64], vmpl: u32) -> io::Result<SevSnpParsedReport> {
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }

    #[repr(C)]
    struct SnpReportResp {
        data: [u8; 4000],
    }

    #[repr(C)]
    struct SnpGuestRequestIoctl {
        msg_version: u8,
        req_data: u64,
        resp_data: u64,
        exitinfo2: u64,
    }

    extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }

    let dev = OpenOptions::new().read(true).write(true).open("/dev/sev-guest")?;
    let req = SnpReportReq { user_data: *nonce_64, vmpl, rsvd: [0u8; 28] };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&req as *const SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    let rc = unsafe { ioctl(dev.as_raw_fd(), SNP_GET_REPORT_IOCTL, &mut ioctl_arg) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let status = u32::from_le_bytes([resp.data[0], resp.data[1], resp.data[2], resp.data[3]]);
    let report_sz = u32::from_le_bytes([resp.data[4], resp.data[5], resp.data[6], resp.data[7]]) as usize;
    if status != 0 || report_sz < SEV_SNP_REPORT_LEN {
        return Err(io::Error::new(io::ErrorKind::Other, "SEVSNP_FIRMWARE_REPORT_ERROR"));
    }
    // 32-byte msg_report_resp header precedes the 1,184-byte attestation report
    parse_and_verify_sevsnp_report(&resp.data[32..32 + SEV_SNP_REPORT_LEN], nonce_64, true)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

// ==================== 3. FFI BRIDGE FOR EvoCryptSiliconTEEVault ====================
/// Probes AMD SEV-SNP first, then TPM 2.0 PCR0..PCR7.
/// Writes a 32-byte hardware measurement digest into `out_digest32` and returns:
///   1 = AMD SEV-SNP hardware launch measurement bound
///   2 = TPM 2.0 (/dev/tpmrm0) SHA-256 PCR0..PCR7 bank bound
///   0 = No hardware TEE/TPM device exposed (caller falls back to OS PCR)
#[no_mangle]
pub extern "C" fn evocrypt_hw_measure_silicon_ffi(
    nonce64_ptr: *const u8,
    out_digest32_ptr: *mut u8,
) -> u32 {
    if nonce64_ptr.is_null() || out_digest32_ptr.is_null() {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let mut nonce = [0u8; 64];
        unsafe { std::ptr::copy_nonoverlapping(nonce64_ptr, nonce.as_mut_ptr(), 64); }

        if let Ok(rep) = fetch_linux_sevsnp_report(&nonce, 0) {
            let mut folded = [0u8; 32];
            for i in 0..48 {
                folded[i % 32] ^= rep.measurement[i];
            }
            unsafe { std::ptr::copy_nonoverlapping(folded.as_ptr(), out_digest32_ptr, 32); }
            return 1;
        }
        if let Ok((_ctr, digests)) = read_linux_tpm2_pcrs([0xFF, 0x00, 0x00]) {
            let mut folded = [0u8; 32];
            for d in digests {
                for i in 0..32 {
                    folded[i] ^= d[i];
                }
            }
            unsafe { std::ptr::copy_nonoverlapping(folded.as_ptr(), out_digest32_ptr, 32); }
            return 2;
        }
    }
    0
}

/// Fetches the raw 1,184-byte AMD SEV-SNP Attestation Report from `/dev/sev-guest`
/// bound to a Relying-Party 64-byte challenge nonce. Returns 0 on success.
#[no_mangle]
pub extern "C" fn evocrypt_hw_get_sevsnp_raw_report_ffi(
    nonce64_ptr: *const u8,
    vmpl: u32,
    out_report_1184_ptr: *mut u8,
) -> u32 {
    if nonce64_ptr.is_null() || out_report_1184_ptr.is_null() {
        return 1;
    }
    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        use std::os::unix::io::AsRawFd;

        #[repr(C)]
        struct SnpReportReq { user_data: [u8; 64], vmpl: u32, rsvd: [u8; 28] }
        #[repr(C)]
        struct SnpReportResp { data: [u8; 4000] }
        #[repr(C)]
        struct SnpGuestRequestIoctl { msg_version: u8, req_data: u64, resp_data: u64, exitinfo2: u64 }
        extern "C" { fn ioctl(fd: i32, request: u64, ...) -> i32; }

        let mut nonce = [0u8; 64];
        unsafe { std::ptr::copy_nonoverlapping(nonce64_ptr, nonce.as_mut_ptr(), 64); }

        let dev = match OpenOptions::new().read(true).write(true).open("/dev/sev-guest") {
            Ok(f) => f,
            Err(_) => return 2,
        };
        let req = SnpReportReq { user_data: nonce, vmpl, rsvd: [0u8; 28] };
        let mut resp = SnpReportResp { data: [0u8; 4000] };
        let mut arg = SnpGuestRequestIoctl {
            msg_version: 1,
            req_data: (&req as *const SnpReportReq) as u64,
            resp_data: (&mut resp as *mut SnpReportResp) as u64,
            exitinfo2: 0,
        };
        if unsafe { ioctl(dev.as_raw_fd(), SNP_GET_REPORT_IOCTL, &mut arg) } != 0 {
            return 3;
        }
        let status = u32::from_le_bytes([resp.data[0], resp.data[1], resp.data[2], resp.data[3]]);
        let sz = u32::from_le_bytes([resp.data[4], resp.data[5], resp.data[6], resp.data[7]]) as usize;
        if status != 0 || sz < SEV_SNP_REPORT_LEN {
            return 4;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(resp.data[32..32 + SEV_SNP_REPORT_LEN].as_ptr(), out_report_1184_ptr, SEV_SNP_REPORT_LEN);
        }
        return 0;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = vmpl;
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tpm2_command_and_response_parser() {
        let cmd = build_tpm2_pcr_read_cmd([0x03, 0x00, 0x00]); // PCR0 & PCR1
        assert_eq!(cmd[0..2], [0x80, 0x01]);
        assert_eq!(cmd[6..10], [0x00, 0x00, 0x01, 0x7E]);

        // Synthetic valid TPM2_PCR_Read response with 2 SHA-256 digests
        let mut resp = Vec::new();
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes()); // size placeholder
        resp.extend_from_slice(&0u32.to_be_bytes()); // TPM_RC_SUCCESS
        resp.extend_from_slice(&7u32.to_be_bytes()); // update counter
        resp.extend_from_slice(&1u32.to_be_bytes()); // 1 selection
        resp.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        resp.push(3);
        resp.extend_from_slice(&[0x03, 0x00, 0x00]);
        resp.extend_from_slice(&2u32.to_be_bytes()); // 2 digests
        resp.extend_from_slice(&32u16.to_be_bytes());
        resp.extend_from_slice(&[0xAA; 32]);
        resp.extend_from_slice(&32u16.to_be_bytes());
        resp.extend_from_slice(&[0xBB; 32]);

        let (ctr, digs) = parse_tpm2_pcr_read_resp(&resp).unwrap();
        assert_eq!(ctr, 7);
        assert_eq!(digs.len(), 2);
        assert_eq!(digs[0], [0xAA; 32]);
        assert_eq!(digs[1], [0xBB; 32]);
    }

    #[test]
    fn test_sevsnp_report_parser_and_debug_rejection() {
        let nonce = [0x5Au8; 64];
        let mut raw = [0u8; SEV_SNP_REPORT_LEN];
        raw[0..4].copy_from_slice(&2u32.to_le_bytes()); // version 2
        raw[0x50..0x90].copy_from_slice(&nonce);
        raw[0x90..0xC0].copy_from_slice(&[0xCC; 48]);

        let parsed = parse_and_verify_sevsnp_report(&raw, &nonce, true).unwrap();
        assert_eq!(parsed.measurement, [0xCC; 48]);

        // Set DEBUG bit (bit 19) -> must be rejected fail-closed
        raw[8..16].copy_from_slice(&SEV_SNP_POLICY_DEBUG_BIT.to_le_bytes());
        assert_eq!(parse_and_verify_sevsnp_report(&raw, &nonce, true).unwrap_err(), "SEVSNP_DEBUG_POLICY_FORBIDDEN");
    }
}
