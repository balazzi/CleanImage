import React, { useEffect, useMemo, useState } from "react";

interface WormReceiptRecord {
  archive_period: string;
  verdict: "PASS" | "FAIL";
  pqc_algorithm: string;
  cold_root_pubkey_sha256: string;
  archive_sha256: string;
  tamper_rejection_suite: string;
  r2_archive_key: string;
  verified_at_utc: string;
}

interface HostAttestationRow {
  id: string;
  tenant_id: string;
  host_app_id: string;
  subsystem_id: string;
  node_id: string;
  event_hash: string;
  verified_at_edge: boolean;
  created_at: string;
}

interface ArtifactStatusItem {
  id: number;
  code: string;
  name: string;
  category: "SAFETY" | "SOFTWARE" | "ASSURANCE" | "HARDWARE";
  standard: string;
  status: "BASELINE_VERIFIED" | "PRE_CERT_LAB_PENDING";
}

const TWENTY_ARTIFACT_MATRIX: ArtifactStatusItem[] = [
  { id: 1, code: "FMEA", name: "Failure Modes & Effects Analysis", category: "SAFETY", standard: "IEC 60812", status: "BASELINE_VERIFIED" },
  { id: 2, code: "FMEDA", name: "Failure Modes, Effects & Diagnostic Analysis", category: "SAFETY", standard: "IEC 61508-2", status: "BASELINE_VERIFIED" },
  { id: 3, code: "FTA", name: "Fault Tree Analysis", category: "SAFETY", standard: "IEC 61025", status: "BASELINE_VERIFIED" },
  { id: 4, code: "HAZOP", name: "Hazard & Operability Study", category: "SAFETY", standard: "IEC 61882", status: "BASELINE_VERIFIED" },
  { id: 5, code: "LOPA", name: "Layer of Protection Analysis", category: "SAFETY", standard: "IEC 61511-3", status: "BASELINE_VERIFIED" },
  { id: 6, code: "SRS", name: "Software Requirements Specification", category: "SOFTWARE", standard: "ISO/IEC 29148", status: "BASELINE_VERIFIED" },
  { id: 7, code: "SDS", name: "Software Design Specification", category: "SOFTWARE", standard: "IEEE 1016", status: "BASELINE_VERIFIED" },
  { id: 8, code: "STP", name: "Software Test Plan", category: "SOFTWARE", standard: "ISO/IEC 29119-3", status: "BASELINE_VERIFIED" },
  { id: 9, code: "SVP", name: "Software Verification Plan", category: "SOFTWARE", standard: "IEEE 1012", status: "BASELINE_VERIFIED" },
  { id: 10, code: "SMP", name: "Software Maintenance Plan", category: "SOFTWARE", standard: "ISO/IEC 14764", status: "BASELINE_VERIFIED" },
  { id: 11, code: "SCMP", name: "Software Configuration Management Plan", category: "SOFTWARE", standard: "IEEE 828", status: "BASELINE_VERIFIED" },
  { id: 12, code: "SQAP", name: "Software Quality Assurance Plan", category: "SOFTWARE", standard: "IEEE 730", status: "BASELINE_VERIFIED" },
  { id: 13, code: "V&V", name: "Verification & Validation Traceability Report", category: "SOFTWARE", standard: "IEEE 1012", status: "BASELINE_VERIFIED" },
  { id: 14, code: "SAFETY-CASE", name: "GSN Safety Case Argument", category: "ASSURANCE", standard: "GSN v3 / IEC 61508", status: "BASELINE_VERIFIED" },
  { id: 15, code: "SEC-CASE", name: "Post-Quantum Security Case", category: "ASSURANCE", standard: "ISO 27001 / SP 800-53", status: "BASELINE_VERIFIED" },
  { id: 16, code: "THREAT-MODEL", name: "STRIDE / DREAD Threat Model", category: "ASSURANCE", standard: "STRIDE / DREAD", status: "BASELINE_VERIFIED" },
  { id: 17, code: "PENTEST", name: "Third-Party Penetration Test Report", category: "ASSURANCE", standard: "PTES / CREST-OSCP", status: "PRE_CERT_LAB_PENDING" },
  { id: 18, code: "EMC", name: "Electromagnetic Compatibility Qualification", category: "HARDWARE", standard: "FCC 15B / IEC 61000-4", status: "PRE_CERT_LAB_PENDING" },
  { id: 19, code: "ENV-TEST", name: "Environmental Thermal/Humidity/Vibration", category: "HARDWARE", standard: "MIL-STD-810H", status: "PRE_CERT_LAB_PENDING" },
  { id: 20, code: "MTBF", name: "Analytical MTBF Reliability Prediction", category: "HARDWARE", standard: "Telcordia SR-332", status: "BASELINE_VERIFIED" },
];

export interface SsuoeComplianceMonitorProps {
  edgeSinkBaseUrl: string;
  ownerApiToken: string;
  pinnedColdRootSha256: string;
}

export const SsuoeComplianceMonitor: React.FC<SsuoeComplianceMonitorProps> = ({
  edgeSinkBaseUrl,
  ownerApiToken,
  pinnedColdRootSha256,
}) => {
  const [receipts, setReceipts] = useState<WormReceiptRecord[]>([]);
  const [attestations, setAttestations] = useState<HostAttestationRow[]>([]);
  const [selectedHostApp, setSelectedHostApp] = useState<string>("ALL");
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const loadComplianceData = async () => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const qs = selectedHostApp !== "ALL" ? `?host_app_id=${encodeURIComponent(selectedHostApp)}` : "";
        const res = await fetch(`${edgeSinkBaseUrl.replace(/\/$/, "")}/api/v1/compliance/overview${qs}`, {
          headers: { Authorization: `Bearer ${ownerApiToken}` },
        });
        if (!res.ok) throw new Error(`HTTP_${res.status}`);
        const payload = (await res.json()) as {
          receipts: WormReceiptRecord[];
          attestations: HostAttestationRow[];
        };
        if (active) {
          setReceipts(payload.receipts ?? []);
          setAttestations(payload.attestations ?? []);
        }
      } catch (err) {
        if (active) setErrorMsg(err instanceof Error ? err.message : "COMPLIANCE_FETCH_ERROR");
      } finally {
        if (active) setLoading(false);
      }
    };
    loadComplianceData();
    return () => {
      active = false;
    };
  }, [edgeSinkBaseUrl, ownerApiToken, selectedHostApp]);

  const discoveredHostApps = useMemo(() => {
    const unique = new Set<string>(attestations.map((a) => a.host_app_id));
    return ["ALL", ...Array.from(unique).sort()];
  }, [attestations]);

  const verifiedArtifactCount = TWENTY_ARTIFACT_MATRIX.filter(
    (a) => a.status === "BASELINE_VERIFIED"
  ).length;

  return (
    <section
      style={{
        backgroundColor: "#000000",
        color: "#e6f4ff",
        fontFamily: "'Rajdhani', sans-serif",
        padding: "24px",
        border: "1px solid #00ffff44",
        minHeight: "100vh",
      }}
    >
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid #00ffff55",
          paddingBottom: "16px",
          marginBottom: "24px",
        }}
      >
        <div>
          <h1
            style={{
              fontFamily: "'Orbitron', sans-serif",
              color: "#00ffff",
              fontSize: "22px",
              letterSpacing: "2px",
              margin: 0,
            }}
          >
            SSUOE v4.0 // SOVEREIGN WORM COMPLIANCE TELEMETRY
          </h1>
          <div style={{ fontFamily: "'Share Tech Mono', monospace", fontSize: "12px", color: "#ffd700", marginTop: "6px" }}>
            PINNED COLD-ROOT ML-DSA-87 SHA-256: {pinnedColdRootSha256}
          </div>
        </div>
        <div
          style={{
            backgroundColor: "#0a0e1a",
            border: "1px solid #ffd700",
            padding: "8px 14px",
            fontFamily: "'Share Tech Mono', monospace",
            color: "#ffd700",
            fontSize: "12px",
          }}
        >
          ARTIFACTS: {verifiedArtifactCount}/20 BASELINE | 3 LAB-PENDING
        </div>
      </header>

      {errorMsg && (
        <div
          style={{
            backgroundColor: "#1a0505",
            border: "1px solid #ff3b3b",
            color: "#ff6b6b",
            padding: "12px",
            marginBottom: "20px",
            fontFamily: "'Share Tech Mono', monospace",
          }}
        >
          TELEMETRY LINK FAULT: {errorMsg}
        </div>
      )}

      {/* Panel 1: Monthly WORM-Locked R2 Auditor Receipts */}
      <div style={{ backgroundColor: "#0a0e1a", border: "1px solid #00ffff33", padding: "18px", marginBottom: "24px" }}>
        <h2 style={{ fontFamily: "'Orbitron', sans-serif", color: "#00ffff", fontSize: "15px", marginTop: 0 }}>
          MONTHLY CLOUDFLARE R2 WORM AUDITOR RECEIPTS
        </h2>
        {loading ? (
          <div style={{ fontFamily: "'Share Tech Mono', monospace", color: "#00ffff" }}>SYNCING R2 RECEIPT LEDGER...</div>
        ) : receipts.length === 0 ? (
          <div style={{ fontFamily: "'Share Tech Mono', monospace", color: "#ffd700" }}>
            NO MONTHLY RECEIPTS COMMITTED YET — AWAITING FIRST SCHEDULED OR DISPATCHED ARCHIVE CYCLE.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontFamily: "'Share Tech Mono', monospace", fontSize: "12px" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #00ffff55", color: "#ffd700", textAlign: "left" }}>
                <th style={{ padding: "8px" }}>PERIOD</th>
                <th style={{ padding: "8px" }}>VERDICT</th>
                <th style={{ padding: "8px" }}>TAMPER SUITE</th>
                <th style={{ padding: "8px" }}>ROOT KEY PIN MATCH</th>
                <th style={{ padding: "8px" }}>ARCHIVE SHA-256</th>
                <th style={{ padding: "8px" }}>R2 WORM KEY</th>
              </tr>
            </thead>
            <tbody>
              {receipts.map((r) => {
                const pinMatch = r.cold_root_pubkey_sha256.toLowerCase() === pinnedColdRootSha256.toLowerCase();
                return (
                  <tr key={r.archive_period} style={{ borderBottom: "1px solid #1b2a41" }}>
                    <td style={{ padding: "8px", color: "#00ffff" }}>{r.archive_period}</td>
                    <td style={{ padding: "8px", color: r.verdict === "PASS" ? "#00ff9d" : "#ff4d4d" }}>{r.verdict}</td>
                    <td style={{ padding: "8px" }}>{r.tamper_rejection_suite}</td>
                    <td style={{ padding: "8px", color: pinMatch ? "#00ff9d" : "#ff4d4d" }}>
                      {pinMatch ? "PIN_VERIFIED" : "PIN_MISMATCH_ALERT"}
                    </td>
                    <td style={{ padding: "8px" }}>{r.archive_sha256.slice(0, 16)}...</td>
                    <td style={{ padding: "8px" }}>{r.r2_archive_key}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Panel 2: Multi-Host Supabase RLS Attestation Stream */}
      <div style={{ backgroundColor: "#0a0e1a", border: "1px solid #00ffff33", padding: "18px", marginBottom: "24px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
          <h2 style={{ fontFamily: "'Orbitron', sans-serif", color: "#00ffff", fontSize: "15px", margin: 0 }}>
            UNIVERSAL HOST ATTESTATION STREAM (SUPABASE RLS)
          </h2>
          <label style={{ fontFamily: "'Share Tech Mono', monospace", fontSize: "12px", color: "#ffd700" }}>
            HOST_APP_ID:{" "}
            <select
              value={selectedHostApp}
              onChange={(e) => setSelectedHostApp(e.target.value)}
              style={{
                backgroundColor: "#000000",
                color: "#00ffff",
                border: "1px solid #00ffff",
                fontFamily: "'Share Tech Mono', monospace",
                padding: "4px 8px",
              }}
            >
              {discoveredHostApps.map((app) => (
                <option key={app} value={app}>
                  {app}
                </option>
              ))}
            </select>
          </label>
        </div>

        <table style={{ width: "100%", borderCollapse: "collapse", fontFamily: "'Share Tech Mono', monospace", fontSize: "12px" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid #00ffff55", color: "#ffd700", textAlign: "left" }}>
              <th style={{ padding: "8px" }}>HOST_APP_ID</th>
              <th style={{ padding: "8px" }}>SUBSYSTEM</th>
              <th style={{ padding: "8px" }}>TENANT</th>
              <th style={{ padding: "8px" }}>NODE</th>
              <th style={{ padding: "8px" }}>EVENT SHA-256</th>
              <th style={{ padding: "8px" }}>EDGE PQC</th>
            </tr>
          </thead>
          <tbody>
            {attestations.map((a) => (
              <tr key={a.id} style={{ borderBottom: "1px solid #1b2a41" }}>
                <td style={{ padding: "8px", color: "#00ffff" }}>{a.host_app_id}</td>
                <td style={{ padding: "8px" }}>{a.subsystem_id}</td>
                <td style={{ padding: "8px" }}>{a.tenant_id}</td>
                <td style={{ padding: "8px" }}>{a.node_id}</td>
                <td style={{ padding: "8px" }}>{a.event_hash.slice(0, 16)}...</td>
                <td style={{ padding: "8px", color: a.verified_at_edge ? "#00ff9d" : "#ff4d4d" }}>
                  {a.verified_at_edge ? "VERIFIED" : "UNVERIFIED"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Panel 3: 20-Artifact Engineering Assurance Readiness Matrix */}
      <div style={{ backgroundColor: "#0a0e1a", border: "1px solid #ffd70055", padding: "18px" }}>
        <h2 style={{ fontFamily: "'Orbitron', sans-serif", color: "#ffd700", fontSize: "15px", marginTop: 0 }}>
          20-ARTIFACT ENGINEERING & REGULATORY ASSURANCE MATRIX
        </h2>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(290px, 1fr))", gap: "10px" }}>
          {TWENTY_ARTIFACT_MATRIX.map((art) => (
            <div
              key={art.id}
              style={{
                backgroundColor: "#000000",
                border: `1px solid ${art.status === "BASELINE_VERIFIED" ? "#00ffff44" : "#ffd70088"}`,
                padding: "10px",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", fontFamily: "'Share Tech Mono', monospace", fontSize: "11px" }}>
                <span style={{ color: "#00ffff" }}>#{String(art.id).padStart(2, "0")} {art.code}</span>
                <span style={{ color: art.status === "BASELINE_VERIFIED" ? "#00ff9d" : "#ffd700" }}>{art.status}</span>
              </div>
              <div style={{ fontSize: "14px", fontWeight: 600, marginTop: "4px" }}>{art.name}</div>
              <div style={{ fontFamily: "'Share Tech Mono', monospace", fontSize: "11px", color: "#8fa8c8", marginTop: "2px" }}>
                {art.category} // {art.standard}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
};
