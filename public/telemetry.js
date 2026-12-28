/**
 * CleanImage — Quantum Telemetry Orchestrator & OSHE v4.0 Bare-Metal Controller
 * Zero unsafe HTML sinks, strict CSP nonce compatibility, live 60FPS Vietoris-Rips
 * Topological Manifold & Lindblad Phase Attractor visualizer + live API wiring.
 */
(() => {
  'use strict';

  const gpuCanvas = document.getElementById('telemetry-gpu-canvas');
  const manifoldCanvas = document.getElementById('oshe-manifold-canvas');
  const gpuCtrl =
    window.CleanImageQuantumGPU && gpuCanvas
      ? window.CleanImageQuantumGPU.mount(gpuCanvas, {
          preset: '4K-High',
          authority: 0.96,
          threat: 0.14,
          mesh: 0.88,
          onReady: (info) => {
            const el = document.getElementById('tel-gpu-backend');
            if (el) el.textContent = `${info.backend} · ${info.preset} (${info.renderWidth}×${info.renderHeight})`;
          },
        })
      : null;

  let latestOshe = {
    topologicalBetti0: 2,
    topologicalBetti1: 0,
    quantumPurity: 0.91,
    sheafCohomologyError: 0.0005,
    groundStateEnergy: -7.0,
    reynoldsNumber: 200.48,
  };
  let lastQuarantineId = '';

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      throw new Error(`HTTP ${res.status}`);
    }
    if (!res.ok) throw new Error(data.error || data.reason || `HTTP ${res.status}`);
    return data;
  }

  function initAutoTipsFallback() {
    if (!('interestForElement' in HTMLButtonElement.prototype)) {
      document.querySelectorAll('.tip-btn[popovertarget]').forEach((btn) => {
        const target = document.getElementById(btn.getAttribute('popovertarget'));
        if (!target) return;
        btn.addEventListener('click', (ev) => {
          ev.preventDefault();
          if (typeof target.togglePopover === 'function') target.togglePopover();
        });
      });
    }
  }

  // === 60FPS VIETORIS-RIPS TOPOLOGICAL MANIFOLD & LINDBLAD PHASE ATTRACTOR ===
  function startTopologicalManifoldCanvas() {
    if (!manifoldCanvas) return;
    const ctx = manifoldCanvas.getContext('2d');
    if (!ctx) return;

    const nodes = Array.from({ length: 18 }, (_, i) => {
      const a = (i / 18) * Math.PI * 2;
      return {
        baseAngle: a,
        radiusFrac: i % 2 === 0 ? 0.34 : 0.21,
        speed: i % 2 === 0 ? 0.32 : -0.48,
        phase: i * 0.7,
      };
    });

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = manifoldCanvas.getBoundingClientRect();
      const w = Math.max(320, Math.floor(rect.width * dpr));
      const h = Math.max(220, Math.floor(rect.height * dpr));
      if (manifoldCanvas.width !== w || manifoldCanvas.height !== h) {
        manifoldCanvas.width = w;
        manifoldCanvas.height = h;
      }
    };
    resize();
    window.addEventListener('resize', resize);

    let rafId = 0;
    const render = (nowMs) => {
      const t = nowMs * 0.001;
      const w = manifoldCanvas.width;
      const h = manifoldCanvas.height;
      const cx = w * 0.5;
      const cy = h * 0.52;
      const scale = Math.min(w, h);

      ctx.fillStyle = '#040814';
      ctx.fillRect(0, 0, w, h);

      // Subtle holographic polar coordinate grid
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.12)';
      ctx.lineWidth = 1;
      for (let r = 1; r <= 4; r++) {
        ctx.beginPath();
        ctx.arc(cx, cy, (scale * 0.11) * r, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Compute evolving Vietoris-Rips metric vertices modulated by live purity & Betti-1
      const purity = Number(latestOshe.quantumPurity || 0.91);
      const b1 = Number(latestOshe.topologicalBetti1 || 0);
      const pts = nodes.map((n, idx) => {
        const ang = n.baseAngle + t * n.speed;
        const wobble = Math.sin(t * 1.7 + n.phase) * (0.03 + b1 * 0.02);
        const rad = scale * (n.radiusFrac + wobble);
        return {
          x: cx + Math.cos(ang) * rad,
          y: cy + Math.sin(ang) * rad * 0.86,
          cluster: idx % 2,
        };
      });

      // Draw Vietoris-Rips 1-simplices (Ricci curvature tinted edges)
      const eps = scale * 0.24;
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const dx = pts[i].x - pts[j].x;
          const dy = pts[i].y - pts[j].y;
          const dist = Math.hypot(dx, dy);
          if (dist <= eps) {
            const alpha = (1 - dist / eps) * 0.62;
            ctx.strokeStyle =
              b1 > 0
                ? `rgba(244, 114, 182, ${alpha.toFixed(3)})`
                : `rgba(56, 189, 248, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1.25;
            ctx.beginPath();
            ctx.moveTo(pts[i].x, pts[i].y);
            ctx.lineTo(pts[j].x, pts[j].y);
            ctx.stroke();
          }
        }
      }

      // Draw Lindblad purity coherence halo
      const haloR = scale * (0.14 + 0.08 * purity);
      const grad = ctx.createRadialGradient(cx, cy, haloR * 0.1, cx, cy, haloR * 1.5);
      grad.addColorStop(0, 'rgba(52, 211, 153, 0.32)');
      grad.addColorStop(0.6, 'rgba(99, 102, 241, 0.14)');
      grad.addColorStop(1, 'rgba(4, 8, 20, 0)');
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, haloR * 1.5, 0, Math.PI * 2);
      ctx.fill();

      // Draw topological vertices
      for (const p of pts) {
        ctx.fillStyle = p.cluster === 0 ? '#38bdf8' : '#a78bfa';
        ctx.beginPath();
        ctx.arc(p.x, p.y, 4.2, 0, Math.PI * 2);
        ctx.fill();
      }

      rafId = window.requestAnimationFrame(render);
    };
    rafId = window.requestAnimationFrame(render);
    window.addEventListener('beforeunload', () => window.cancelAnimationFrame(rafId));
  }

  function updateOsheMetricsUi(cycle, statusObj) {
    if (!cycle) return;
    latestOshe = cycle;
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    setText('tel-oshe-status', `OSHE: ${cycle.status}`);
    setText('tel-oshe-latency', `Cycle Latency: ${cycle.latencyNs} ns (${(cycle.latencyNs / 1000).toFixed(1)} µs)`);
    setText('tel-betti-pill', `Betti (β0, β1): (${cycle.topologicalBetti0}, ${cycle.topologicalBetti1})`);
    setText('tel-purity-pill', `Lindblad Tr(ρ²): ${(cycle.quantumPurity * 100).toFixed(2)}%`);
    setText('tel-sheaf-pill', `Sheaf H¹ Err: ${Number(cycle.sheafCohomologyError).toFixed(6)}`);

    setText('kpi-oshe-modules', `${cycle.activeModulesCount || statusObj?.totalModules || 55} Active`);
    setText('kpi-oshe-mlwe', `${cycle.mlweSignatureNorm}`);
    setText('kpi-oshe-energy', `${Number(cycle.groundStateEnergy).toFixed(4)}`);
    const shortRegime = String(cycle.trafficRegime || 'LAMINAR').split('_')[0];
    setText('kpi-oshe-fluid', `${shortRegime} (Re ${Number(cycle.reynoldsNumber).toFixed(0)})`);
    setText('badge-oshe-watchdog', `WATCHDOG: ${cycle.watchdogState}`);

    const out = document.getElementById('out-oshe');
    if (out) {
      out.textContent =
        `ENGINE: ${cycle.engine} v${cycle.version} | NATIVE RUST BIN=${cycle.nativeBinaryExecuted} | LATENCY=${cycle.latencyNs} ns\n` +
        `STATUS: ${cycle.status} | SELF-CHECK=${cycle.selfCheckPassed} | ZK-LARS=${cycle.zkLarsVerified} | QEC CLEAN=${cycle.qecLogicalClean}\n` +
        `M-LWE ||t||=${cycle.mlweSignatureNorm} | ISING H_f=${cycle.groundStateEnergy} | VQE=${cycle.vqeEnergy} | MPS ENTROPY=${cycle.mpsEntanglementEntropy}\n` +
        `ANYON UNITARITY=${cycle.anyonBraidUnitarity} | FIEDLER λ2=${cycle.fiedlerLambda2} | KAM STABLE=${cycle.kamTorusStable}\n` +
        `FLOQUET EPOCH=${cycle.floquetEpoch} (phase=${cycle.floquetPhase}) | JARZYNSKI ΔF=${cycle.jarzynskiFreeEnergyMs} ms | W1 DRIFT=${cycle.wassersteinDrift}\n` +
        `MALLIAVIN ARR=$${Number(cycle.malliavinExpectedArrUsd).toLocaleString()} | MFG PRICE=$${cycle.mfgEquilibriumPriceUsd} | CHERN-SIMONS=${cycle.chernSimonsWinding} | WAL FRAMES=${cycle.walVerifiedFrames}`;
    }
  }

  async function hydrateAll() {
    try {
      const [orch, av, ast] = await Promise.all([
        api('/api/telemetry/orchestrator'),
        api('/api/antivirus/status'),
        api('/api/ast/status'),
      ]);
      if (orch.oshe?.latestCycle) {
        updateOsheMetricsUi(orch.oshe.latestCycle, orch.oshe);
      }
      const snap = orch.latest;
      if (snap) {
        const riskEl = document.getElementById('kpi-orch-risk');
        if (riskEl) riskEl.textContent = `${snap.correlatedThreatIndex} / 100`;
        const chainEl = document.getElementById('badge-orch-chain');
        if (chainEl) chainEl.textContent = `CHAIN=${orch.historyLength} · ${orch.chainValid ? 'VERIFIED' : 'ALERT'}`;
        const outOrch = document.getElementById('out-orch');
        if (outOrch) {
          outOrch.textContent =
            `SNAPSHOT ${snap.snapshotId} | SECURITY=${snap.globalSecurityScore}/100 | THREAT=${snap.correlatedThreatIndex}/100 (${snap.posture.toUpperCase()})\n` +
            `ML-DSA-65 SIG VERIFIED=${snap.signatureVerified} | SHA3=${String(snap.snapshotSha3 || '').slice(0, 44)}…\n` +
            `WAF BLOCKED=${snap.subsystems.cyberAndAntivirus.wafBlockedTotal} | AV QUARANTINED=${snap.subsystems.cyberAndAntivirus.avQuarantinedCount} | AST REMEDIATIONS=${snap.subsystems.astMutator.totalRemediations}\n` +
            `AUTO-REMEDIATION TRIGGERED=${snap.autoRemediationTriggered} | REPUTATION AUTHORITY=${snap.subsystems.reputationSwarm.authorityScore}/100`;
        }
        if (gpuCtrl) gpuCtrl.setTelemetry({ threat: snap.correlatedThreatIndex / 100 });
      }
      const avKpi = document.getElementById('kpi-av-vault');
      if (avKpi) avKpi.textContent = `${av.quarantineVaultItems.length} Sealed`;
      if (av.quarantineVaultItems.length > 0) {
        lastQuarantineId = av.quarantineVaultItems[av.quarantineVaultItems.length - 1].quarantineId;
      }
      const astBadge = document.getElementById('badge-ast-epoch');
      if (astBadge) astBadge.textContent = `MTD EPOCH ${ast.polymorphicEpoch} · ${ast.totalMutations} RUNS`;
    } catch (err) {
      const out = document.getElementById('out-orch');
      if (out) out.textContent = `Telemetry hydrate notice: ${err.message}`;
    }
  }

  document.getElementById('btn-oshe-cycle')?.addEventListener('click', async () => {
    try {
      const cycle = await api('/api/oshe/cycle', { method: 'POST', body: '{}' });
      updateOsheMetricsUi(cycle, null);
    } catch (err) {
      document.getElementById('out-oshe').textContent = `OSHE cycle notice: ${err.message}`;
    }
  });

  document.getElementById('btn-oshe-chaos')?.addEventListener('click', async () => {
    const out = document.getElementById('out-oshe');
    try {
      const c = await api('/api/oshe/chaos', { method: 'POST', body: '{}' });
      out.textContent =
        `OSHE 6-FAULT CHAOS CAMPAIGN | SURVIVED=${c.scenariosSurvived}/${c.scenariosExecuted} | ALL PASSED=${c.allPassed} | LATENCY=${c.latencyNs} ns\n` +
        `• Surface Code QEC Bit-Flip Recovered : ${c.qecBitflipRecovered}\n` +
        `• Memory Canary Tamper Healed         : ${c.canaryTamperHealed}\n` +
        `• Split-Brain Sheaf Reconverged       : ${c.splitBrainReconverged}\n` +
        `• eBPF/XDP SYN-Flood Dropped          : ${c.synFloodXdpDropped}\n` +
        `• Minkowski FTL Replay Blocked        : ${c.spacelikeReplayBlocked}\n` +
        `• CRC32C WAL Tamper Detected          : ${c.walTamperDetected}`;
    } catch (err) {
      out.textContent = `Chaos notice: ${err.message}`;
    }
  });

  document.getElementById('btn-oshe-bench')?.addEventListener('click', async () => {
    const out = document.getElementById('out-oshe');
    try {
      const b = await api('/api/oshe/bench', { method: 'POST', body: '{}' });
      out.textContent =
        `OSHE SILICON MICROBENCHMARK (NATIVE=${b.nativeBinaryExecuted})\n` +
        `• Z_3329 Forward NTT Average : ${b.nttAvgNs} ns (${(b.nttAvgNs / 1000).toFixed(2)} µs)\n` +
        `• Full 55-Module Closed Loop : ${b.closedLoopAvgUs} µs\n` +
        `• Ising Ground Energy Sink   : ${b.lastEnergy}`;
    } catch (err) {
      out.textContent = `Benchmark notice: ${err.message}`;
    }
  });

  document.getElementById('btn-orch-snapshot')?.addEventListener('click', async () => {
    const out = document.getElementById('out-orch');
    try {
      const res = await api('/api/telemetry/orchestrator/snapshot', {
        method: 'POST',
        body: JSON.stringify({ triggerAutoRemediationIfElevated: true }),
      });
      if (res.osheCycle) updateOsheMetricsUi(res.osheCycle, null);
      hydrateAll();
    } catch (err) {
      out.textContent = `Snapshot notice: ${err.message}`;
    }
  });

  document.getElementById('btn-orch-otlp')?.addEventListener('click', async () => {
    const out = document.getElementById('out-orch');
    try {
      const otlp = await api('/api/telemetry/otlp');
      out.textContent = JSON.stringify(otlp, null, 2).slice(0, 1800);
    } catch (err) {
      out.textContent = `OTLP notice: ${err.message}`;
    }
  });

  document.getElementById('btn-orch-refresh')?.addEventListener('click', hydrateAll);

  document.getElementById('btn-ast-mutate')?.addEventListener('click', async () => {
    const out = document.getElementById('out-ast');
    try {
      const mode = document.getElementById('ast-mode').value;
      const sourceCode = document.getElementById('ast-source').value;
      const res = await api('/api/ast/mutate', {
        method: 'POST',
        body: JSON.stringify({ sourceCode, mode, seedLabel: 'telemetry-studio' }),
      });
      const badge = document.getElementById('badge-ast-epoch');
      if (badge) badge.textContent = `MTD EPOCH ${res.polymorphicEpoch}`;
      out.textContent =
        `MUTATION ${res.mutationId} (${res.mode}) | AST NODES=${res.astNodeCount} | TOKENS=${res.tokenCount} | REMEDIATIONS=${res.remediations.length}\n` +
        `ML-DSA-65 SIG VERIFIED=${res.signatureVerified} | SHA3=${res.mutatedSha3.slice(0, 40)}…\n` +
        res.remediations.map((r) => `[${r.ruleId}/${r.severity}] L${r.line}: ${r.description}`).join('\n') +
        `\n\n--- HARDENED OUTPUT ---\n${res.mutatedCode}`;
    } catch (err) {
      out.textContent = `AST-Mutator notice: ${err.message}`;
    }
  });

  document.getElementById('btn-av-scan')?.addEventListener('click', async () => {
    const out = document.getElementById('out-av');
    try {
      const sampleName = document.getElementById('av-sample-name').value;
      const content = document.getElementById('av-sample-content').value;
      const res = await api('/api/antivirus/scan', {
        method: 'POST',
        body: JSON.stringify({ sampleName, content, autoQuarantine: true }),
      });
      if (res.quarantineId) lastQuarantineId = res.quarantineId;
      out.textContent =
        `SCAN ${res.scanId} | VERDICT=${res.verdict.toUpperCase()} | SCORE=${res.threatScore}/100 | QUARANTINED=${res.quarantined} (${res.quarantineId || 'none'})\n` +
        `ENGINES: ${res.enginesEvaluated.join(', ')}\n` +
        `SHA3: ${res.hashes.sha3.slice(0, 44)}…\n` +
        res.findings.map((f) => `[${f.ruleId}/${f.severity}] ${f.description}`).join('\n');
      hydrateAll();
    } catch (err) {
      out.textContent = `Antivirus notice: ${err.message}`;
    }
  });

  document.getElementById('btn-av-sweep')?.addEventListener('click', async () => {
    const out = document.getElementById('out-av');
    try {
      const r = await api('/api/antivirus/sweep', { method: 'POST', body: '{}' });
      out.textContent =
        `AUTONOMOUS CORE OS FIM SWEEP ${r.sweepId}\n` +
        `FILES CHECKED=${r.filesChecked} | CLEAN=${r.cleanFiles} | FLAGGED=${r.flaggedFiles} | QUARANTINED=${r.quarantinedCount}\n` +
        `DURATION=${r.durationMs} ms | RULES EPOCH=${r.rulesEpoch}`;
    } catch (err) {
      out.textContent = `Sweep notice: ${err.message}`;
    }
  });

  document.getElementById('btn-av-purge')?.addEventListener('click', async () => {
    const out = document.getElementById('out-av');
    if (!lastQuarantineId) {
      out.textContent = 'No quarantined vault item selected yet — run Scan & Auto-Quarantine first.';
      return;
    }
    try {
      const r = await api('/api/antivirus/quarantine/purge', {
        method: 'POST',
        body: JSON.stringify({ quarantineId: lastQuarantineId }),
      });
      out.textContent = `PURGED=${r.purged} | QUARANTINE ID=${r.quarantineId}`;
      lastQuarantineId = '';
      hydrateAll();
    } catch (err) {
      out.textContent = `Purge notice: ${err.message}`;
    }
  });

  initAutoTipsFallback();
  startTopologicalManifoldCanvas();
  hydrateAll();
})();
