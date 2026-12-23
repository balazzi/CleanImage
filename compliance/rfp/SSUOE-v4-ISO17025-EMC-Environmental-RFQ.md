# REQUEST FOR QUOTATION (RFQ) — ISO/IEC 17025 ACCREDITED HARDWARE QUALIFICATION
## EMC & Environmental Test Specification — SSUOE v4.0 Edge Supervisor Reference Appliance

- **Issuer:** Jahson AI Quantum Ventures LLC
- **Equipment Under Test (EUT):** SSUOE v4.0 Industrial Edge Supervisor Appliance (Domain-Agnostic Reference Enclosure: Industrial SoC + ECC DDR5 + pSLC NVMe + Discrete TPM 2.0 + Dual GbE / Cellular Telemetry)
- **Laboratory Requirement:** Active ISO/IEC 17025 Accreditation covering FCC/CISPR EMC and MIL-STD-810H / IEC 60068 Environmental Chambers

---

### 1. Electromagnetic Compatibility (EMC) Qualification Matrix
| Test ID | Standard | Test Parameters | Required Performance Criterion |
| :--- | :--- | :--- | :--- |
| `EMC-01` | FCC Part 15 Subpart B / CISPR 32 | Radiated Emissions (30 MHz – 6 GHz) | >= 6 dB margin below Class A/B limit |
| `EMC-02` | CISPR 32 | Conducted Emissions (150 kHz – 30 MHz, AC/DC Mains) | >= 6 dB margin below limit |
| `EMC-03` | IEC 61000-4-2 | Electrostatic Discharge (+/- 8 kV Contact, +/- 15 kV Air) | Criterion B: zero hash-chain break; auto-recovery <= 5s |
| `EMC-04` | IEC 61000-4-3 | Radiated RF Immunity (80 MHz – 6 GHz, 10 V/m) | Criterion A: continuous ML-DSA-87 signing & telemetry |
| `EMC-05` | IEC 61000-4-4 | Electrical Fast Transient / Burst (+/- 2 kV Power, +/- 1 kV I/O) | Criterion A: zero dropped signed envelopes |
| `EMC-06` | IEC 61000-4-5 | Surge Immunity (+/- 2 kV Line-Earth, +/- 1 kV Line-Line) | Criterion B: intact local ring buffer, zero data loss |

### 2. Environmental Stress Qualification Matrix
| Test ID | Standard | Stress Profile | Required Functional Verification |
| :--- | :--- | :--- | :--- |
| `ENV-01` | MIL-STD-810H Method 502.7 | Cold Operating Soak: -20 C for 24 continuous hours | Cold boot + continuous SSUOE heartbeat attestation |
| `ENV-02` | MIL-STD-810H Method 501.7 | High-Temp Operating Soak: +65 C for 48 continuous hours | Zero ECC memory errors, zero thermal shutdown |
| `ENV-03` | MIL-STD-810H Method 507.6 | Damp Heat / Humidity: 95% RH non-condensing, 10x 24-hr cycles | Post-test insulation resistance >= 100 MOhm, zero corrosion |
| `ENV-04` | MIL-STD-810H Method 514.8 | Random Vibration: 5–500 Hz, 2.0 Grms, 3 orthogonal axes (1 hr/axis) | Zero connector unseating, zero NVMe I/O fault |

### 3. Active Telemetry Verification During Lab Stress
During every active EMC and Environmental run, the EUT executes `pqc_compliance_cli` continuous attestation at 1 Hz. Following each test, the lab exports the recorded JSONL stream so `scripts/verify-r2-archive-offline.sh` confirms **zero corrupted hashes or dropped ML-DSA-87 signatures**.

### 4. Accredited Deliverables Required
- Signed ISO/IEC 17025 EMC Test Report with chamber calibration certificates and spectral plots.
- Signed ISO/IEC 17025 Environmental Test Report with thermal/humidity/accelerometer chamber logs.
- Formal Declaration of Conformity (DoC) package ready for inclusion in the monthly SSUOE v4.0 WORM archive.
