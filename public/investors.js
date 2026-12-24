/**
 * CleanImage Investor Relations & Unit Economics Interactive Controller
 * Zero External Dependencies · Zero innerHTML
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

  let latestSnapshot = null;

  const canvas = document.getElementById('investor-gpu-canvas');
  if (canvas && window.CleanImageQuantumGPU) {
    window.CleanImageQuantumGPU.mount(canvas, {
      preset: '4K-High',
      authority: 0.98,
      threat: 0.05,
      mesh: 0.9,
      onReady(info) {
        const b = document.getElementById('inv-gpu-backend');
        if (b) b.textContent = info.backend;
      },
    });
  }

  function updateArrSimulator() {
    const s = Math.max(0, Number(document.getElementById('sim-starter')?.value || 0));
    const e = Math.max(0, Number(document.getElementById('sim-exec')?.value || 0));
    const ent = Math.max(0, Number(document.getElementById('sim-ent')?.value || 0));
    const v = Math.max(0, Number(document.getElementById('sim-vip')?.value || 0));
    const g = Math.max(0, Number(document.getElementById('sim-gov')?.value || 0));

    const totalAccounts = s + e + ent + v + g;
    const mrr = s * 99 + e * 299 + ent * 899 + v * 2499 + g * 7500;
    const arr = mrr * 12;
    const grossProfit = Math.round(arr * 0.914);
    const arpu = totalAccounts > 0 ? Math.round(mrr / totalAccounts) : 0;

    const out = document.getElementById('out-arr-sim');
    if (out) {
      out.textContent =
        `ACTIVE PAID ACCOUNTS: ${totalAccounts.toLocaleString()}\n` +
        `BLENDED MONTHLY ARPU: $${arpu.toLocaleString()}/mo\n` +
        `MONTHLY RECURRING REVENUE (MRR): $${mrr.toLocaleString()}\n` +
        `ANNUAL RECURRING REVENUE (ARR):  $${arr.toLocaleString()}\n` +
        `EST. ANNUAL GROSS PROFIT (91.4%): $${grossProfit.toLocaleString()}`;
    }
  }

  for (const id of ['sim-starter', 'sim-exec', 'sim-ent', 'sim-vip', 'sim-gov']) {
    document.getElementById(id)?.addEventListener('input', updateArrSimulator);
  }
  updateArrSimulator();

  async function loadInvestorData() {
    try {
      const resp = await fetch('/api/investors/overview');
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      latestSnapshot = data;

      const setTxt = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = String(v); };
      setTxt('inv-tam', `$${data.marketSizing.tamBillionsUsd}B`);
      setTxt('inv-sam', `$${data.marketSizing.samBillionsUsd}B`);
      setTxt('inv-gm', `${data.unitEconomics.grossMarginPercent}%`);
      setTxt('inv-ltvcac', `${data.unitEconomics.ltvToCacRatio}×`);
      setTxt('inv-arpu', `$${data.unitEconomics.blendedArpuMonthlyUsd.toLocaleString()}`);
      setTxt('inv-readiness', `${data.tractionAndTechnicalMoat.releaseTargetsReady} Targets`);

      const tbody = document.getElementById('inv-scenarios-tbody');
      if (tbody) {
        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
        for (const sc of data.revenueScenarios || []) {
          tbody.appendChild(el('tr', {}, [
            el('th', { scope: 'row', text: sc.stage }),
            el('td', { 'data-label': 'Active Customers', text: sc.customers.toLocaleString() }),
            el('td', { 'data-label': 'ARR', text: `$${sc.arrUsd.toLocaleString()}` }),
            el('td', { 'data-label': 'Gross Profit (91.4%)', text: `$${sc.grossProfitUsd.toLocaleString()}` }),
          ]));
        }
      }

      const moat = document.getElementById('out-inv-moat');
      if (moat) {
        const m = data.tractionAndTechnicalMoat;
        moat.textContent =
          `ZERO EXTERNAL RUNTIME DEPENDENCIES: ${data.unitEconomics.zeroExternalRuntimeDependencies}\n` +
          `CATALOG SHA3-256 CHECKSUM: ${data.catalogChecksumSha3.slice(0, 40)}…\n` +
          `NIST PQC STANDARDS: ${m.nistPqcStandards.join(', ')}\n` +
          `NATIVE RUST #![no_std] CRATES: ${m.nativeRustNoStdCrates.join(', ')}\n` +
          `COMPLIANCE ASSURANCE ARTIFACTS: ${m.complianceArtifactsVerified}/20 SHA-256 VERIFIED\n` +
          `AUTONOMOUS SWARM: ${m.autonomousSwarmAgents} Agents | RELEASE TARGETS: ${m.releaseTargetsReady}`;
      }
    } catch {
      // Resilient offline fallback
    }
  }

  document.getElementById('btn-export-investor-brief')?.addEventListener('click', () => {
    const payload = latestSnapshot || { company: 'CleanImage', note: 'Offline snapshot' };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cleanimage-investor-brief.json';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  loadInvestorData();
})();
