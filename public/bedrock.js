/**
 * CleanImage Bedrock Core Native OS & Reputation Crisis War-Room Controller (`public/bedrock.js`)
 * Zero unsafe HTML sinks, strict CSP nonce compatibility, live 16-daemon process matrix + War-Room wiring.
 */
(() => {
  'use strict';

  const gpuCanvas = document.getElementById('bedrock-gpu-canvas');
  if (window.CleanImageQuantumGPU && gpuCanvas) {
    window.CleanImageQuantumGPU.mount(gpuCanvas, {
      preset: '4K-High',
      authority: 0.98,
      threat: 0.11,
      mesh: 0.92,
      onReady: (info) => {
        const pill = document.getElementById('bedrock-gpu-pill');
        if (pill) pill.textContent = `${info.backend} · ${info.preset} (${info.renderWidth}×${info.renderHeight})`;
      },
    });
  }

  async function api(url, opts = {}) {
    const res = await window.fetch(url, {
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

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function makeNode(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function renderDaemonGrid(processes) {
    const grid = document.getElementById('bedrock-daemon-grid');
    if (!grid || !Array.isArray(processes)) return;
    while (grid.firstChild) grid.removeChild(grid.firstChild);

    for (const proc of processes) {
      const card = makeNode('div', 'ci-daemon-card');
      const top = makeNode('div', 'ci-daemon-top');
      top.appendChild(makeNode('span', 'ci-daemon-pid', `PID ${proc.pid} · ${proc.subsystemLayer}`));
      top.appendChild(
        makeNode(
          'span',
          proc.status === 'RUNNING_OPTIMAL' ? 'ci-daemon-state is-ok' : 'ci-daemon-state',
          `${proc.healthScore}% · ${proc.status === 'RUNNING_OPTIMAL' ? 'OPTIMAL' : proc.status}`,
        ),
      );
      card.appendChild(top);
      card.appendChild(makeNode('strong', 'ci-daemon-title', proc.title));
      card.appendChild(
        makeNode(
          'small',
          'ci-daemon-meta',
          `${proc.daemonId} | Tick ${proc.lamportTick} | Cap ${proc.memoryCapItems} | Heals ${proc.selfHealCount}`,
        ),
      );
      grid.appendChild(card);
    }
  }

  function formatExhibits(exhibits) {
    if (!Array.isArray(exhibits) || exhibits.length === 0) return 'No sealed exhibits yet.';
    return exhibits
      .slice(0, 4)
      .map(
        (e) =>
          `[${e.exhibitId}] ${e.entityName} (${e.platform} · ${e.severity.toUpperCase()}) | ML-DSA-65 Verified=${e.signatureVerified}\n` +
          `  Actor: ${e.authorHandleRedacted} | SHA3: ${e.contentSha3.slice(0, 28)}… | BLAKE3: ${e.contentBlake3.slice(0, 20)}…\n` +
          `  Policy: ${e.platformPolicyCitations[0]}`,
      )
      .join('\n\n');
  }

  async function hydrateBedrock() {
    try {
      const matrix = await api('/api/bedrock/status');
      const pulse = matrix.latestPulse;
      const kernel = matrix.kernel;
      const war = matrix.warRoom;

      if (pulse) {
        setText('kpi-brk-readiness', `${pulse.readinessScore}%`);
        setText('bedrock-verdict-pill', pulse.operationalVerdict);
        setText(
          'out-bedrock-pulse',
          `ECOSYSTEM PULSE: ${pulse.pulseId} | VERDICT: ${pulse.operationalVerdict} (${pulse.durationMs} ms)\n` +
            `OSHE 55-MODULE RUST: ${pulse.subsystemChecks.oshe55RustEquilibrium} (Purity=${pulse.subsystemChecks.osheQuantumPurity})\n` +
            `SSUOE PQC: ${pulse.subsystemChecks.ssuoeNativePqcReady} | AV CLEAN: ${pulse.subsystemChecks.antivirusCleanSweep} | AST SIGNED: ${pulse.subsystemChecks.astCanaryDeterminismVerified}\n` +
            `CHECKPOINT: ${pulse.checkpointId} | PROOF SHA3: ${pulse.proofSha3.slice(0, 44)}…`,
        );
      }

      if (kernel) {
        setText('kpi-brk-daemons', `${kernel.optimalDaemons} / ${kernel.totalDaemons} Optimal`);
        setText('kpi-brk-clock', `Tick ${kernel.lamportClock}`);
        setText(
          'kpi-brk-memory',
          `${kernel.memoryHygiene.heapUsedMb} MB (${kernel.memoryHygiene.boundedInvariantVerified ? 'O(1) Bounded' : 'Check'})`,
        );
        setText(
          'tag-brk-chain',
          `CHECKPOINT CHAIN: ${kernel.checkpointChainValid ? 'VALID' : 'ALERT'} (${kernel.totalCheckpoints} Sealed)`,
        );
        renderDaemonGrid(kernel.processes);
      }

      if (war) {
        setText('kpi-brk-exhibits', `${war.totalSealedExhibits} Exhibits Verified`);
        setText('out-war-exhibits', formatExhibits(war.exhibits));
      }
    } catch (err) {
      setText('out-bedrock-pulse', `Bedrock hydrate notice: ${err.message}`);
    }
  }

  document.getElementById('btn-bedrock-pulse')?.addEventListener('click', async () => {
    setText('out-bedrock-pulse', 'Executing closed-loop 16-engine Bedrock Ecosystem Pulse…');
    try {
      await api('/api/bedrock/pulse', { method: 'POST', body: '{}' });
      await hydrateBedrock();
    } catch (err) {
      setText('out-bedrock-pulse', `Pulse notice: ${err.message}`);
    }
  });

  document.getElementById('btn-bedrock-checkpoint')?.addEventListener('click', async () => {
    try {
      const cp = await api('/api/bedrock/checkpoint', {
        method: 'POST',
        body: JSON.stringify({ label: 'WAR_ROOM_MANUAL_SEAL' }),
      });
      setText(
        'out-bedrock-pulse',
        `SEALED ML-DSA-65 CHECKPOINT ${cp.checkpointId} (Epoch ${cp.epoch} · Tick ${cp.lamportClock})\n` +
          `STATE SHA3: ${cp.stateSha3}\n` +
          `ML-DSA-65 SIG PREFIX: ${cp.mldsa65SignatureHexPrefix}… | VERIFIED=${cp.verified}`,
      );
      hydrateBedrock();
    } catch (err) {
      setText('out-bedrock-pulse', `Checkpoint notice: ${err.message}`);
    }
  });

  document.getElementById('btn-bedrock-rollback')?.addEventListener('click', async () => {
    try {
      const rb = await api('/api/bedrock/rollback', { method: 'POST', body: '{}' });
      setText(
        'out-bedrock-pulse',
        `ATOMIC ROLLBACK VERIFIED=${rb.rolledBack} | RESTORED=${rb.restoredCheckpointId} | TICK=${rb.lamportClock}\n${rb.reason}`,
      );
    } catch (err) {
      setText('out-bedrock-pulse', `Rollback notice: ${err.message}`);
    }
  });

  document.getElementById('btn-war-analyze')?.addEventListener('click', async () => {
    const entityName = document.getElementById('war-entity').value;
    const niche = document.getElementById('war-niche').value;
    const platform = document.getElementById('war-platform').value;
    const claim = document.getElementById('war-claim').value;
    try {
      const res = await api('/api/war-room/analyze-crisis', {
        method: 'POST',
        body: JSON.stringify({
          entityName,
          niche,
          signals: [
            { authorHandle: '@burner_bot_9101', platform, content: claim, rating: 1, postedMinutesAgo: 4 },
            { authorHandle: '@burner_bot_9102', platform, content: claim, rating: 1, postedMinutesAgo: 7 },
            { authorHandle: '@anon_user_5512', platform, content: `${claim} Boycott immediately!`, rating: 1, postedMinutesAgo: 9 },
            { authorHandle: '@fake_clone_0089', platform, content: claim, rating: 1, postedMinutesAgo: 11 },
          ],
        }),
      });
      setText(
        'out-war-analyze',
        `ANALYSIS ${res.analysisId} | CLASSIFICATION: ${res.classification}\n` +
          `CRISIS SCORE: ${res.compositeCrisisScore}/100 | Z-SCORE SPIKE: ${res.zScoreSpike} | VELOCITY: ${res.velocityPerHour}/hr\n` +
          `JACCARD SHINGLE OVERLAP: ${res.lexicalSimilarityIndex} | BURNER RATIO: ${res.burnerHandleRatio}\n` +
          `DIRECTIVE: ${res.recommendedEscalation}`,
      );
    } catch (err) {
      setText('out-war-analyze', `Crisis analyze notice: ${err.message}`);
    }
  });

  document.getElementById('btn-war-seal')?.addEventListener('click', async () => {
    try {
      const ex = await api('/api/war-room/seal-evidence', {
        method: 'POST',
        body: JSON.stringify({
          entityName: document.getElementById('war-entity').value,
          niche: document.getElementById('war-niche').value,
          platform: document.getElementById('war-platform').value,
          authorHandle: document.getElementById('ev-handle').value,
          statementExcerpt: document.getElementById('war-claim').value,
          severity: document.getElementById('ev-severity').value,
        }),
      });
      await hydrateBedrock();
      setText(
        'out-war-exhibits',
        `NEWLY SEALED EXHIBIT ${ex.exhibitId} | ML-DSA-65 VERIFIED=${ex.signatureVerified}\n` +
          `SHA3-256: ${ex.contentSha3}\n` +
          `STATUTORY BASIS: ${ex.statutoryCitations.join(' | ')}\n` +
          `PLATFORM CITATION: ${ex.platformPolicyCitations[0]}`,
      );
    } catch (err) {
      setText('out-war-exhibits', `Seal evidence notice: ${err.message}`);
    }
  });

  document.getElementById('btn-war-recover')?.addEventListener('click', async () => {
    try {
      const pb = await api('/api/war-room/launch-recovery', {
        method: 'POST',
        body: JSON.stringify({
          entityName: document.getElementById('war-entity').value,
          niche: document.getElementById('war-niche').value,
          platform: document.getElementById('war-platform').value,
          crisisSummary: document.getElementById('war-claim').value,
          currentAuthorityScore: 79.4,
        }),
      });
      setText(
        'out-war-playbook',
        `PLAYBOOK ${pb.playbookId} | AUDIT-AGENT APPROVED=${pb.auditApproved} | PROOF=${pb.auditProofSha3.slice(0, 28)}…\n` +
          `AUTHORITY TRAJECTORY: Now ${pb.authorityTrajectory.currentScore} → 72h ${pb.authorityTrajectory.projected72h} → 14d ${pb.authorityTrajectory.projected14d} → 30d ${pb.authorityTrajectory.projected30d}\n\n` +
          `[EXECUTIVE PUBLIC STATEMENT]\n${pb.executivePublicStatement}\n\n` +
          `[PLATFORM TRUST & SAFETY BRIEF]\n${pb.platformDisputeBrief}\n\n` +
          `[SERP PAGE-1 DISPLACEMENT ASSETS]\n` +
          pb.serpDisplacementAssets.map((a) => `• ${a.channel}: "${a.assetTitle}" (${a.targetRankWindow})`).join('\n'),
      );
    } catch (err) {
      setText('out-war-playbook', `Playbook notice: ${err.message}`);
    }
  });

  hydrateBedrock();
})();
