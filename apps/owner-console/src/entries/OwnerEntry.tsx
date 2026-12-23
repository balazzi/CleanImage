import React, { useState } from "react";
import { SsuoeComplianceMonitor } from "../components/SsuoeComplianceMonitor";

/**
 * Sovereign Owner Console entrypoint compiled EXCLUSIVELY into dist-owner/.
 * Bearer token is entered in-memory at runtime (never baked into static assets).
 */
const OwnerEntry: React.FC = () => {
  const defaultSink = import.meta.env.VITE_SSUOE_EDGE_SINK_URL ?? "";
  const defaultPin =
    import.meta.env.VITE_SSUOE_PINNED_COLD_ROOT_SHA256 ??
    "0000000000000000000000000000000000000000000000000000000000000000";

  const [edgeSinkBaseUrl, setEdgeSinkBaseUrl] = useState<string>(defaultSink);
  const [pinnedSha256, setPinnedSha256] = useState<string>(defaultPin);
  const [ownerToken, setOwnerToken] = useState<string>("");
  const [unlocked, setUnlocked] = useState<boolean>(false);

  if (!unlocked) {
    return (
      <main
        style={{
          backgroundColor: "#000000",
          color: "#e6f4ff",
          fontFamily: "'Rajdhani', sans-serif",
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "24px",
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (edgeSinkBaseUrl.trim() && ownerToken.trim()) {
              setUnlocked(true);
            }
          }}
          style={{
            width: "100%",
            maxWidth: "560px",
            backgroundColor: "#0a0e1a",
            border: "1px solid #ffd70088",
            padding: "28px",
          }}
        >
          <h1
            style={{
              fontFamily: "'Orbitron', sans-serif",
              color: "#ffd700",
              fontSize: "18px",
              letterSpacing: "1.5px",
              marginTop: 0,
            }}
          >
            SSUOE v4.0 // SOVEREIGN OWNER CONSOLE AUTH
          </h1>
          <div style={{ marginBottom: "14px" }}>
            <label style={{ display: "block", fontFamily: "'Share Tech Mono', monospace", fontSize: "12px", color: "#00ffff", marginBottom: "6px" }}>
              EDGE SINK BASE URL
            </label>
            <input
              type="url"
              required
              placeholder="https://ssuoe-v4-telemetry-sink.<subdomain>.workers.dev"
              value={edgeSinkBaseUrl}
              onChange={(e) => setEdgeSinkBaseUrl(e.target.value)}
              style={{
                width: "100%",
                boxSizing: "border-box",
                backgroundColor: "#000000",
                color: "#e6f4ff",
                border: "1px solid #00ffff66",
                padding: "10px",
                fontFamily: "'Share Tech Mono', monospace",
              }}
            />
          </div>
          <div style={{ marginBottom: "14px" }}>
            <label style={{ display: "block", fontFamily: "'Share Tech Mono', monospace", fontSize: "12px", color: "#00ffff", marginBottom: "6px" }}>
              PINNED COLD-ROOT ML-DSA-87 SHA-256
            </label>
            <input
              type="text"
              required
              minLength={64}
              maxLength={64}
              value={pinnedSha256}
              onChange={(e) => setPinnedSha256(e.target.value.trim())}
              style={{
                width: "100%",
                boxSizing: "border-box",
                backgroundColor: "#000000",
                color: "#ffd700",
                border: "1px solid #00ffff66",
                padding: "10px",
                fontFamily: "'Share Tech Mono', monospace",
              }}
            />
          </div>
          <div style={{ marginBottom: "20px" }}>
            <label style={{ display: "block", fontFamily: "'Share Tech Mono', monospace", fontSize: "12px", color: "#00ffff", marginBottom: "6px" }}>
              OWNER BEARER TOKEN (MEMORY-ONLY)
            </label>
            <input
              type="password"
              required
              value={ownerToken}
              onChange={(e) => setOwnerToken(e.target.value)}
              style={{
                width: "100%",
                boxSizing: "border-box",
                backgroundColor: "#000000",
                color: "#e6f4ff",
                border: "1px solid #ffd70088",
                padding: "10px",
                fontFamily: "'Share Tech Mono', monospace",
              }}
            />
          </div>
          <button
            type="submit"
            style={{
              width: "100%",
              backgroundColor: "#00ffff",
              color: "#000000",
              border: "none",
              padding: "12px",
              fontFamily: "'Orbitron', sans-serif",
              fontWeight: 700,
              letterSpacing: "1.5px",
              cursor: "pointer",
            }}
          >
            ESTABLISH SOVEREIGN TELEMETRY SESSION
          </button>
        </form>
      </main>
    );
  }

  return (
    <SsuoeComplianceMonitor
      edgeSinkBaseUrl={edgeSinkBaseUrl}
      ownerApiToken={ownerToken}
      pinnedColdRootSha256={pinnedSha256}
    />
  );
};

export default OwnerEntry;
