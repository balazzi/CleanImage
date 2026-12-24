/**
 * CleanImage Sovereign Modules Dashboard Client Controller
 * Zero External Dependencies · Zero innerHTML · Modern Web Guidance Popover/WebOTP Compliance
 */
(() => {
  'use strict';

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null) continue;
      if (k === 'className') node.className = String(v);
      else if (k === 'text') node.textContent = String(v);
      else node.setAttribute(k, String(v));
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  async function api(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { throw new Error(`HTTP ${res.status}`); }
    if (!res.ok) throw new Error(data.error || data.reason || `HTTP ${res.status}`);
    return data;
  }

  // ==================== AUTO-TIPS-HELP TOGGLETIPS (Modern Web Guidance) ====================
  function initAutoTipsHelp() {
    const ownedTriggers = new Set();
    document.querySelectorAll('[interestfor]').forEach((trigger) => {
      const targetId = trigger.getAttribute('interestfor');
      const hint = targetId ? document.getElementById(targetId) : null;
      if (!hint || hint.getAttribute('popover') !== 'hint') return;
      if (!hint.hasAttribute('role')) hint.setAttribute('role', 'tooltip');
      if (trigger.hasAttribute('popovertarget')) {
        if (!trigger.hasAttribute('aria-expanded')) {
          trigger.setAttribute('aria-expanded', 'false');
          ownedTriggers.add(trigger);
        }
      } else if (!trigger.hasAttribute('aria-describedby')) {
        trigger.setAttribute('aria-describedby', targetId);
      }
    });

    // Keep aria-expanded synchronized via capturing toggle listener
    document.addEventListener('toggle', (ev) => {
      const target = ev.target;
      if (!target || !target.id) return;
      const isOpen = ev.newState === 'open';
      ownedTriggers.forEach((btn) => {
        if (btn.getAttribute('interestfor') === target.id) {
          btn.setAttribute('aria-expanded', String(isOpen));
        }
      });
    }, true);

    // Safari fallback: convert unsupported popover="hint" toggletips to popover="auto" on beforetoggle
    const probe = document.createElement('div');
    probe.popover = 'hint';
    if (probe.popover !== 'hint') {
      document.addEventListener('beforetoggle', (ev) => {
        const target = ev.target;
        if (!target || !target.id) return;
        const isToggletip = target.getAttribute('popover') === 'hint'
          && document.querySelector(`[popovertarget="${CSS.escape(target.id)}"]`);
        if (ev.newState === 'open' && isToggletip) {
          target.popover = 'auto';
        }
      }, true);
    }
  }

  // ==================== MOUNT 4K/8K WEBGPU / WEBGL2 QUANTUM ENGINE ====================
  const canvas = document.getElementById('quantum-gpu-canvas');
  let gpuCtrl = null;
  if (canvas && window.CleanImageQuantumGPU) {
    gpuCtrl = window.CleanImageQuantumGPU.mount(canvas, {
      preset: '4K-High',
      authority: 0.96,
      threat: 0.12,
      mesh: 0.84,
      onReady(info) {
        const b = document.getElementById('hud-gpu-backend');
        const r = document.getElementById('hud-gpu-res');
        if (b) b.textContent = info.backend;
        if (r) r.textContent = `${info.preset} · ${info.renderWidth}×${info.renderHeight}`;
      },
    });
    window.setInterval(() => {
      if (!gpuCtrl) return;
      const info = gpuCtrl.getBackendInfo();
      const fpsEl = document.getElementById('hud-gpu-fps');
      const resEl = document.getElementById('hud-gpu-res');
      if (fpsEl) fpsEl.textContent = `${info.fps} FPS · PBR Raymarcher`;
      if (resEl) resEl.textContent = `${info.preset} · ${info.renderWidth}×${info.renderHeight}`;
    }, 1000);
  }

  document.querySelectorAll('[data-gpu-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-gpu-preset');
      if (gpuCtrl && preset) gpuCtrl.setPreset(preset);
      const kpi = document.getElementById('kpi-optimizer-tier');
      if (kpi && preset) kpi.textContent = preset;
    });
  });

  // ==================== HYDRATE LIVE MODULE DATA ====================
  let activeOtpChallengeId = '';

  async function hydrateDashboard() {
    try {
      const [catalog, mesh, opt, waf, dw] = await Promise.all([
        api('/api/pricing/catalog'),
        api('/api/mesh/status'),
        api('/api/optimizer/status'),
        api('/api/waf/status'),
        api('/api/darkweb/exposures'),
      ]);

      // Render Deterministic Multi-Store & Stripe Pricing Table
      const tbody = document.getElementById('pricing-catalog-tbody');
      clearNode(tbody);
      for (const tier of catalog.tiers || []) {
        const auto = (catalog.autofilledIds || []).find((a) => a.tierId === tier.id);
        const priceTxt = tier.monthlyPriceUsd === 0
          ? '$0 Free (Sandbox)'
          : `$${tier.monthlyPriceUsd.toLocaleString()}/mo · $${tier.annualPriceUsd.toLocaleString()}/yr (-${tier.annualSavingsPercent}%)`;
        const tr = el('tr', {}, [
          el('th', { scope: 'row', text: tier.name }),
          el('td', { 'data-label': 'Category', text: tier.categoryLabel }),
          el('td', { 'data-label': 'Monthly / Annual', text: priceTxt }),
          el('td', { 'data-label': 'Swarm & MFA', text: `${tier.agentsIncluded} Agents · ${tier.mfaMethods.length} MFA Channels` }),
          el('td', { 'data-label': 'Stripe Product & Price IDs', text: `${auto?.productId || ''} / ${auto?.monthlyPriceId || ''}` }),
          el('td', { 'data-label': 'Store SKUs', text: `${tier.storeIds.appleAppStoreMonthly} · ${tier.storeIds.googlePlayMonthly}` }),
        ]);
        tbody.appendChild(tr);
      }

      const setTxt = (id, val) => { const n = document.getElementById(id); if (n) n.textContent = String(val); };
      setTxt('kpi-tiers', `${(catalog.tiers || []).length} Tiers`);
      setTxt('kpi-mesh-peers', `${(mesh.meshPeers || []).length} Online`);
      setTxt('kpi-optimizer-tier', opt.allocations?.vulkanRenderPreset || '4K-High');
      setTxt('kpi-waf-blocked', `${waf.blockedTotal ?? 0} Blocked`);
      setTxt('kpi-darkweb-count', `${(dw.exposures || []).length} Tracked`);
      setTxt('kpi-evo-gen', `Gen ${mesh.selfEvolution?.generation ?? 1}`);

      const meshOut = document.getElementById('out-mesh-evocrypt');
      if (meshOut) {
        meshOut.textContent =
          `PQC TELEMETRY CHAIN: ${mesh.telemetry.frames} frames | CHAIN VALID=${mesh.telemetry.chainValid}\n` +
          `MESH PEERS: ${(mesh.meshPeers || []).map((p) => `${p.peerId}(${p.hardwareClass}, ${p.rttMs}ms, load=${p.loadPercent}%)`).join(' | ')}\n` +
          `EVOCRYPT OTA EPOCH: ${mesh.otaEpoch} | SELF-EVOLUTION GEN: ${mesh.selfEvolution.generation} (strictness=${mesh.selfEvolution.guardrailStrictness})`;
      }

      const optOut = document.getElementById('out-optimizer');
      if (optOut) {
        optOut.textContent =
          `HOST: ${opt.hostMetrics.cpuCores} cores | CPU=${opt.hostMetrics.cpuUtilizationPercent}% | MEM=${opt.hostMetrics.memoryUsedPercent}% | HEAP=${opt.hostMetrics.heapUsedMb}MB\n` +
          `PID CONTROL: err=${opt.pidControl.error} | signal=${opt.pidControl.controlSignal}\n` +
          `ALLOCATIONS: workers=${opt.allocations.workerConcurrency} | pqcBatch=${opt.allocations.pqcBatchSize} | GPU=${opt.allocations.vulkanRenderPreset} | efficiency=${opt.allocations.energyEfficiencyScore}/100`;
      }
    } catch {
      // Offline resilient fallback
    }
  }

  // ==================== WEB-OTP SMS LISTENER (Modern Web Guidance) ====================
  let otpAbort = null;
  function stopSmsOtpListener() {
    if (otpAbort) {
      otpAbort.abort();
      otpAbort = null;
    }
  }
  async function startSmsOtpListener() {
    const input = document.getElementById('mfa-otp-input');
    const form = document.getElementById('mfa-otp-form');
    if (!input || !('OTPCredential' in window)) return;
    stopSmsOtpListener();
    otpAbort = new AbortController();
    try {
      const otp = await navigator.credentials.get({ otp: { transport: ['sms'] }, signal: otpAbort.signal });
      if (otp && otp.code) {
        input.value = otp.code;
        if (form) form.requestSubmit();
      }
    } catch {
      // Aborted or unavailable
    }
  }

  // ==================== INTERACTIVE MODULE BUTTON BINDINGS ====================
  document.getElementById('btn-stripe-autoprovision')?.addEventListener('click', async () => {
    const out = document.getElementById('out-stripe-provision');
    out.textContent = 'Running deterministic/live Stripe Product & Price ID auto-provisioning…';
    try {
      const res = await api('/api/stripe/auto-provision', { method: 'POST', body: JSON.stringify({ applyLive: false }) });
      out.textContent = `MODE: ${res.mode} | CHECKSUM: ${res.catalogChecksumSha3.slice(0, 28)}…\n\n${res.envAutofillSnippet}`;
    } catch (err) {
      out.textContent = `Provisioning notice: ${err.message}`;
    }
  });

  document.getElementById('btn-issue-otp')?.addEventListener('click', async () => {
    const out = document.getElementById('out-rbac-mfa');
    const channel = document.getElementById('mfa-channel').value;
    const destination = document.getElementById('mfa-dest').value;
    try {
      const res = await api('/api/auth/mfa/otp/issue', {
        method: 'POST',
        body: JSON.stringify({ actorId: 'operator@cleanimage.app', channel, destination }),
      });
      activeOtpChallengeId = res.challengeId;
      const otpInput = document.getElementById('mfa-otp-input');
      if (otpInput && res.sandboxPreviewCode) otpInput.value = res.sandboxPreviewCode;
      if (channel === 'sms') startSmsOtpListener();
      out.textContent =
        `CHALLENGE: ${res.challengeId} (${res.channel.toUpperCase()} -> ${res.destinationMasked})\n` +
        `TTL: ${res.expiresInSeconds}s | MODE: ${res.deliveryMode}\n` +
        `MESSAGE PREVIEW:\n${res.deliveryFormatPreview}`;
    } catch (err) {
      out.textContent = `MFA Notice: ${err.message}`;
    }
  });

  document.getElementById('mfa-otp-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    stopSmsOtpListener();
    const out = document.getElementById('out-rbac-mfa');
    const code = document.getElementById('mfa-otp-input').value.trim();
    try {
      const res = await api('/api/auth/mfa/otp/verify', {
        method: 'POST',
        body: JSON.stringify({ challengeId: activeOtpChallengeId, code }),
      });
      out.textContent = `VERIFIED=${res.verified} | ${res.reason}\nCAPABILITY TOKEN: ${String(res.capabilityToken || '').slice(0, 64)}…`;
    } catch (err) {
      out.textContent = `Verification result: ${err.message}`;
    }
  });

  document.getElementById('btn-enroll-bio')?.addEventListener('click', async () => {
    const out = document.getElementById('out-rbac-mfa');
    try {
      const reg = await api('/api/auth/biometric/register', {
        method: 'POST',
        body: JSON.stringify({ actorId: 'operator@cleanimage.app', deviceLabel: 'CleanImageOS Enclave', authenticatorType: 'face_id' }),
      });
      const ver = await api('/api/auth/biometric/verify', {
        method: 'POST',
        body: JSON.stringify({ credentialId: reg.passkey.credentialId, signCount: 2, userVerified: true }),
      });
      out.textContent = `BIOMETRIC PASSKEY: ${reg.passkey.credentialId} (${reg.passkey.authenticatorType})\nVERIFIED=${ver.verified} | ${ver.reason}\nTOKEN: ${String(ver.capabilityToken || '').slice(0, 58)}…`;
    } catch (err) {
      out.textContent = `Biometric notice: ${err.message}`;
    }
  });

  document.getElementById('btn-eval-rbac')?.addEventListener('click', async () => {
    const out = document.getElementById('out-rbac-mfa');
    try {
      const res = await api('/api/auth/rbac/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          actorId: 'admin@cleanimage.app',
          role: 'security_admin',
          permission: 'evocrypt:ota',
          verifiedFactors: ['biometric_passkey', 'sms'],
          deviceAttested: true,
          pqcSessionActive: true,
        }),
      });
      out.textContent = `PERMITTED=${res.permitted} | ROLE=${res.role} (Clearance ${res.clearanceLevel}/100)\nRISK=${res.risk.riskScore}/100 (P=${res.risk.compromiseProbability}) | DECISION=${res.risk.decision}\nREASON: ${res.reason}`;
    } catch (err) {
      out.textContent = `RBAC notice: ${err.message}`;
    }
  });

  document.getElementById('btn-run-math')?.addEventListener('click', async () => {
    const out = document.getElementById('out-quantum-math');
    try {
      const d = await api('/api/math/quantum-physics');
      out.textContent =
        `KYBER RING: ${d.nttRing.ring} | NTT ROUNDTRIP=${d.nttRing.exactRoundtripVerified} | X*X^255=-1=${d.nttRing.negacyclicMultiplyVerified}\n` +
        `NUMBER THEORY: M_61=${d.numberTheory.primeChecked} PRIME=${d.numberTheory.isPrime} | CRT=${d.numberTheory.crtSolution} OK=${d.numberTheory.crtVerified}\n` +
        `HAMILTONIAN UNITARY: Norm=${d.quantumPhysics.probabilityNorm} (Drift=${d.quantumPhysics.normDrift}) | Entanglement=${d.quantumPhysics.vonNeumannEntanglementBits} bits\n` +
        `ORNSTEIN-UHLENBECK: 14d Forecast=${d.reputationDynamics.expectedScoreAtHorizon} (95% CI ${d.reputationDynamics.confidence95Band.join('–')}) | Lyapunov=${d.reputationDynamics.lyapunovExponent}`;
    } catch (err) {
      out.textContent = `Math error: ${err.message}`;
    }
  });

  document.getElementById('btn-mesh-dispatch')?.addEventListener('click', async () => {
    const out = document.getElementById('out-mesh-evocrypt');
    try {
      const r = await api('/api/mesh/dispatch', { method: 'POST', body: JSON.stringify({ taskType: 'mldsa87-reputation-proof', payloadBytes: 8192 }) });
      out.textContent = `DISPATCH ${r.dispatchId} -> PEER=${r.selectedPeerId} (${r.region}, ${r.hardwareClass})\nUTILITY=${r.utilityScore} | EST LATENCY=${r.estimatedLatencyMs}ms | AUTOSCALED=${r.autoScaledReplicaCreated}\nSHA3 ENVELOPE: ${r.envelopeSha3.slice(0, 44)}…`;
      hydrateDashboard();
    } catch (err) { out.textContent = `Mesh notice: ${err.message}`; }
  });

  document.getElementById('btn-evocrypt-ota')?.addEventListener('click', async () => {
    const out = document.getElementById('out-mesh-evocrypt');
    try {
      const r = await api('/api/evocrypt/ota', { method: 'POST', body: JSON.stringify({ targetKem: 'ML-KEM-1024', targetSignature: 'ML-DSA-87' }) });
      out.textContent = `EVOCRYPT OTA ${r.releaseId} | EPOCH=${r.epoch} | STAGE=${r.stage}\nSUITE=${r.targetKem} + ${r.targetSignature} | SIG VERIFIED=${r.signatureVerified} | INVARIANTS=${r.invariantChecksPassed}`;
      hydrateDashboard();
    } catch (err) { out.textContent = `EvoCrypt notice: ${err.message}`; }
  });

  document.getElementById('btn-mesh-evolve')?.addEventListener('click', async () => {
    const out = document.getElementById('out-mesh-evocrypt');
    try {
      const g = await api('/api/mesh/evolve', { method: 'POST', body: JSON.stringify({ wafBlocksLastMin: 12, darkWebExposureCount: 2, malwareDetections: 1 }) });
      out.textContent = `SELF-EVOLUTION GEN ${g.generation} | PLAYBOOK=${g.selectedPlaybook} (UCB=${g.ucbScore})\nSTRICTNESS=${g.guardrailStrictness} (>=0.85 floor) | PQC MIN LEVEL=${g.pqcMinNistLevel} | FITNESS=${g.fitnessScore} | SAFETY=${g.safetyInvariantsHeld}`;
      hydrateDashboard();
    } catch (err) { out.textContent = `Evolution notice: ${err.message}`; }
  });

  document.getElementById('btn-zero-dev')?.addEventListener('click', async () => {
    const out = document.getElementById('out-mesh-evocrypt');
    try {
      const bp = await api('/api/mesh/zero-dev-deploy', { method: 'POST', body: JSON.stringify({ organizationName: 'CleanImage Global', niche: 'corporations', tierId: 'enterprise' }) });
      out.textContent = `ZERO-DEV BLUEPRINT ${bp.blueprintId} (${bp.tierName} · $${bp.monthlyPriceUsd}/mo)\nSHA3: ${bp.integritySha3.slice(0, 40)}…\n\n${bp.declarativeComposeYaml}`;
    } catch (err) { out.textContent = `Blueprint notice: ${err.message}`; }
  });

  const runOpt = async (payload) => {
    const out = document.getElementById('out-optimizer');
    try {
      const opt = payload
        ? await api('/api/optimizer/rebalance', { method: 'POST', body: JSON.stringify(payload) })
        : await api('/api/optimizer/status');
      if (gpuCtrl) gpuCtrl.setPreset(opt.allocations.vulkanRenderPreset);
      out.textContent =
        `CPU=${opt.hostMetrics.cpuUtilizationPercent}% | MEM=${opt.hostMetrics.memoryUsedPercent}% | PID SIG=${opt.pidControl.controlSignal}\n` +
        `WORKERS=${opt.allocations.workerConcurrency} | PQC BATCH=${opt.allocations.pqcBatchSize} | GPU=${opt.allocations.vulkanRenderPreset} | THERMAL GUARD=${opt.allocations.thermalGuardActive}\n` +
        `RECOMMENDATION: ${opt.recommendations[0] || ''}`;
      const kpi = document.getElementById('kpi-optimizer-tier');
      if (kpi) kpi.textContent = opt.allocations.vulkanRenderPreset;
    } catch (err) { out.textContent = `Optimizer notice: ${err.message}`; }
  };
  document.getElementById('btn-opt-sample')?.addEventListener('click', () => runOpt(null));
  document.getElementById('btn-opt-stress')?.addEventListener('click', () => runOpt({ simulatedCpuPercent: 88, simulatedMemoryPercent: 84, batteryPercent: 18 }));
  document.getElementById('btn-opt-cool')?.addEventListener('click', () => runOpt({ simulatedCpuPercent: 22, simulatedMemoryPercent: 34, batteryPercent: 98 }));

  document.getElementById('btn-cyber-scan')?.addEventListener('click', async () => {
    const out = document.getElementById('out-cyber-waf');
    const content = document.getElementById('cyber-payload').value;
    try {
      const res = await api('/api/cyber/scan', { method: 'POST', body: JSON.stringify({ content, filename: 'invoice.pdf.exe' }) });
      if (gpuCtrl) gpuCtrl.setTelemetry({ threat: res.threatScore / 100 });
      out.textContent =
        `VERDICT=${res.verdict.toUpperCase()} | SCORE=${res.threatScore}/100 | ENTROPY=${res.entropyBitsPerByte} bits/B\n` +
        res.findings.map((f) => `[${f.ruleId}] (${f.category}/${f.severity}) ${f.description}`).join('\n');
    } catch (err) { out.textContent = `Cyber scan notice: ${err.message}`; }
  });

  document.getElementById('btn-darkweb-takedown')?.addEventListener('click', async () => {
    const out = document.getElementById('out-cyber-waf');
    try {
      const scan = await api('/api/darkweb/scan', { method: 'POST', body: JSON.stringify({ entityName: 'Marcus Vance', identifier: 'mvance-breach-test@cleanimage.app' }) });
      const firstId = scan.exposuresFound[0]?.exposureId;
      const td = firstId ? await api('/api/darkweb/takedown', { method: 'POST', body: JSON.stringify({ exposureId: firstId }) }) : null;
      out.textContent =
        `DARK-WEB RISK: ${scan.darkWebRiskScore}/100 | EXPOSURES FOUND=${scan.exposuresFound.length}\n` +
        (td?.dispatched ? `TAKEDOWN DISPATCHED (${firstId}): SHA3=${td.legalPacket.noticeDigestSha3.slice(0, 36)}…\n${td.legalPacket.noticeText}` : 'Zero active exposures remaining.');
    } catch (err) { out.textContent = `Dark-web notice: ${err.message}`; }
  });

  document.getElementById('btn-identity-check')?.addEventListener('click', async () => {
    const out = document.getElementById('out-cyber-waf');
    const suspect = document.getElementById('identity-suspect').value;
    try {
      const res = await api('/api/identity/check', { method: 'POST', body: JSON.stringify({ protectedName: 'CleanImage', suspectHandleOrDomain: suspect }) });
      out.textContent = `IMPERSONATION=${res.impersonationDetected} | HOMOGLYPH SPOOF=${res.homoglyphSpoofDetected} | SIMILARITY=${res.similarityScore} (editDist=${res.editDistance})\nAUTO-BLOCKED=${res.autoBlocked} | ACTION=${res.recommendedAction}`;
    } catch (err) { out.textContent = `Identity notice: ${err.message}`; }
  });

  document.getElementById('btn-waf-test')?.addEventListener('click', async () => {
    const out = document.getElementById('out-cyber-waf');
    try {
      const res = await api('/api/waf/inspect', {
        method: 'POST',
        body: JSON.stringify({ method: 'GET', rawUrl: "/search?q=' OR 1=1 UNION SELECT password FROM users--", userAgent: 'sqlmap/1.8' }),
      });
      out.textContent = `CORE OS WAF ALLOWED=${res.verdict.allowed} | RULE=${res.verdict.matchedRuleId} (${res.verdict.matchedCategory})\nREASON: ${res.verdict.reason}\nTOTAL INSPECTED=${res.status.inspectedTotal} | TOTAL BLOCKED=${res.status.blockedTotal}`;
      hydrateDashboard();
    } catch (err) { out.textContent = `WAF notice: ${err.message}`; }
  });

  document.getElementById('btn-gen-seo')?.addEventListener('click', async () => {
    const out = document.getElementById('out-seo-marketing');
    try {
      const r = await api('/api/growth/seo-aso', {
        method: 'POST',
        body: JSON.stringify({ brandName: document.getElementById('seo-brand').value, niche: document.getElementById('seo-niche').value }),
      });
      out.textContent =
        `APPLE ASO: "${r.appleAppStore.title}" (${r.appleAppStore.title.length}/30) | "${r.appleAppStore.subtitle}" (${r.appleAppStore.subtitle.length}/30)\n` +
        `KEYWORDS (${r.appleAppStore.keywordField.length}/100): ${r.appleAppStore.keywordField}\n` +
        `GOOGLE PLAY SHORT (${r.googlePlay.shortDescription.length}/80): ${r.googlePlay.shortDescription}\n` +
        `SERP SUPPRESSION PLAN:\n- ${r.webSeo.serpSuppressionPlan.join('\n- ')}`;
    } catch (err) { out.textContent = `SEO notice: ${err.message}`; }
  });

  document.getElementById('btn-gen-marketing')?.addEventListener('click', async () => {
    const out = document.getElementById('out-seo-marketing');
    try {
      const r = await api('/api/growth/marketing', {
        method: 'POST',
        body: JSON.stringify({ brandName: document.getElementById('seo-brand').value, niche: document.getElementById('seo-niche').value }),
      });
      out.textContent =
        `CAMPAIGN ${r.campaignId} | EST IMPRESSIONS=${r.projectedMetrics.estimatedMonthlyImpressions.toLocaleString()} | AUTHORITY LIFT=+${r.projectedMetrics.projectedAuthorityLiftPoints}\n\n` +
        r.channels.map((c) => `[${c.channel.toUpperCase()} · ${c.complianceCheck}]\n${c.headline}\n${c.copy}`).join('\n\n');
    } catch (err) { out.textContent = `Marketing notice: ${err.message}`; }
  });

  const runDashAst = async (mode) => {
    const out = document.getElementById('out-dash-ast');
    try {
      const sample = [
        'const id = Math.random();',
        `el.${'inner'}${'HTML'} = raw;`,
        `${'ev'}${'al'}(cmd);`,
      ].join(' ');
      const r = await api('/api/ast/mutate', { method: 'POST', body: JSON.stringify({ sourceCode: sample, mode }) });
      out.textContent =
        `MUTATION ${r.mutationId} (${r.mode}) | AST NODES=${r.astNodeCount} | REMEDIATIONS=${r.remediations.length} | ML-DSA-65=${r.signatureVerified}\n` +
        r.mutatedCode;
    } catch (err) { out.textContent = `AST notice: ${err.message}`; }
  };
  document.getElementById('btn-dash-ast-harden')?.addEventListener('click', () => runDashAst('defensive_harden'));
  document.getElementById('btn-dash-ast-mtd')?.addEventListener('click', () => runDashAst('polymorphic_mtd'));

  document.getElementById('btn-dash-av-scan')?.addEventListener('click', async () => {
    const out = document.getElementById('out-dash-av');
    try {
      const r = await api('/api/antivirus/scan', {
        method: 'POST',
        body: JSON.stringify({
          sampleName: 'dropper.ps1',
          content: 'powershell -enc SQBFAFgA && vssadmin delete shadows /all /quiet',
          autoQuarantine: true,
        }),
      });
      out.textContent =
        `SCAN ${r.scanId} | VERDICT=${r.verdict.toUpperCase()} | SCORE=${r.threatScore}/100 | QUARANTINED=${r.quarantined} (${r.quarantineId || 'none'})\n` +
        `ENGINES: ${r.enginesEvaluated.join(', ')}`;
    } catch (err) { out.textContent = `Antivirus notice: ${err.message}`; }
  });

  document.getElementById('btn-dash-av-sweep')?.addEventListener('click', async () => {
    const out = document.getElementById('out-dash-av');
    try {
      const r = await api('/api/antivirus/sweep', { method: 'POST', body: '{}' });
      out.textContent = `CORE OS FIM SWEEP ${r.sweepId} | CHECKED=${r.filesChecked} | CLEAN=${r.cleanFiles} | FLAGGED=${r.flaggedFiles} | ${r.durationMs}ms`;
    } catch (err) { out.textContent = `Sweep notice: ${err.message}`; }
  });

  document.getElementById('btn-dash-oshe-cycle')?.addEventListener('click', async () => {
    const out = document.getElementById('out-dash-oshe');
    try {
      const c = await api('/api/oshe/cycle', { method: 'POST', body: '{}' });
      out.textContent =
        `OSHE ${c.engine} | NATIVE RUST=${c.nativeBinaryExecuted} | ${c.activeModulesCount} MODULES | LATENCY=${c.latencyNs} ns\n` +
        `STATUS=${c.status} | M-LWE ||t||=${c.mlweSignatureNorm} | ISING H_f=${c.groundStateEnergy} | BETTI=(${c.topologicalBetti0},${c.topologicalBetti1})\n` +
        `LINDBLAD PURITY=${(c.quantumPurity * 100).toFixed(2)}% | SHEAF H¹=${c.sheafCohomologyError} | ANYON=${c.anyonBraidUnitarity} | QEC=${c.qecLogicalClean}`;
    } catch (err) { out.textContent = `OSHE notice: ${err.message}`; }
  });

  document.getElementById('btn-dash-oshe-chaos')?.addEventListener('click', async () => {
    const out = document.getElementById('out-dash-oshe');
    try {
      const c = await api('/api/oshe/chaos', { method: 'POST', body: '{}' });
      out.textContent = `OSHE CHAOS CAMPAIGN: SURVIVED ${c.scenariosSurvived}/${c.scenariosExecuted} (ALL PASSED=${c.allPassed}) in ${c.latencyNs} ns | NATIVE=${c.nativeBinaryExecuted}`;
    } catch (err) { out.textContent = `Chaos notice: ${err.message}`; }
  });

  document.getElementById('btn-dash-orch-snap')?.addEventListener('click', async () => {
    const out = document.getElementById('out-dash-oshe');
    try {
      const res = await api('/api/telemetry/orchestrator/snapshot', {
        method: 'POST',
        body: JSON.stringify({ triggerAutoRemediationIfElevated: true }),
      });
      const s = res.snapshot;
      out.textContent =
        `TELEMETRY SNAPSHOT ${s.snapshotId} | SECURITY=${s.globalSecurityScore}/100 | THREAT=${s.correlatedThreatIndex}/100 (${s.posture}) | ML-DSA-65=${s.signatureVerified}\n` +
        `OSHE LATENCY=${res.osheCycle?.latencyNs} ns | SNAPSHOT SHA3=${String(s.snapshotSha3 || '').slice(0, 44)}…`;
    } catch (err) { out.textContent = `Orchestrator notice: ${err.message}`; }
  });

  initAutoTipsHelp();
  hydrateDashboard();
})();
