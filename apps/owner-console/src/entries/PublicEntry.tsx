import React, { useEffect, useState } from "react";

interface EdgeHealthResponse {
  engine: string;
  mode: string;
  pqc_standard: string;
  status: string;
  utc: string;
}

/**
 * Public-safe status portal compiled into dist-public/.
 * Contains zero references to privileged owner consoles, admin tokens, or internal tables.
 */
const PublicEntry: React.FC = () => {
  const sinkUrl = (import.meta.env.VITE_SSUOE_EDGE_SINK_URL ?? "").replace(/\/$/, "");
  const [health, setHealth] = useState<EdgeHealthResponse | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

  useEffect(() => {
    if (!sinkUrl) return;
    let mounted = true;
    fetch(`${sinkUrl}/api/v1/health`)
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP_${res.status}`))))
      .then((data: EdgeHealthResponse) => {
        if (mounted) setHealth(data);
      })
      .catch((err: unknown) => {
        if (mounted) setProbeError(err instanceof Error ? err.message : "HEALTH_PROBE_FAILED");
      });
    return () => {
      mounted = false;
    };
  }, [sinkUrl]);

  return (
    <main
      style={{
        backgroundColor: "#000000",
        color: "#e6f4ff",
        fontFamily: "'Rajdhani', sans-serif",
        minHeight: "100vh",
        padding: "32px",
      }}
    >
      <div
        style={{
          maxWidth: "880px",
          margin: "0 auto",
          backgroundColor: "#0a0e1a",
          border: "1px solid #00ffff55",
          padding: "28px",
        }}
      >
        <h1
          style={{
            fontFamily: "'Orbitron', sans-serif",
            color: "#00ffff",
            fontSize: "22px",
            letterSpacing: "2px",
            marginTop: 0,
          }}
        >
          SSUOE v4.0 // PUBLIC ORCHESTRATOR STATUS
        </h1>
        <p style={{ fontSize: "16px", lineHeight: 1.5, color: "#c4d8ee" }}>
          Domain-agnostic universal orchestration substrate secured by NIST FIPS 203 ML-KEM-1024 and
          NIST FIPS 204 ML-DSA-87 post-quantum cryptography.
        </p>

        <div
          style={{
            marginTop: "20px",
            padding: "16px",
            backgroundColor: "#000000",
            border: "1px solid #ffd70066",
            fontFamily: "'Share Tech Mono', monospace",
            fontSize: "13px",
          }}
        >
          {!sinkUrl && (
            <div style={{ color: "#ffd700" }}>
              EDGE SINK: CONFIGURE VITE_SSUOE_EDGE_SINK_URL TO ENABLE LIVE LIVENESS PROBE
            </div>
          )}
          {probeError && <div style={{ color: "#ff5c5c" }}>EDGE PROBE ERROR: {probeError}</div>}
          {health && (
            <>
              <div style={{ color: "#00ff9d" }}>STATUS: {health.status}</div>
              <div>ENGINE: {health.engine}</div>
              <div>PQC STANDARD: {health.pqc_standard}</div>
              <div>UTC TIMESTAMP: {health.utc}</div>
            </>
          )}
        </div>
      </div>
    </main>
  );
};

export default PublicEntry;
