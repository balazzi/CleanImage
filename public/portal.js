/**
 * CleanImage v1.1 — Multi-Tenant Sovereign Client Portal Controller
 * Zero unsafe HTML sinks, strict CSP nonce compatibility.
 */
(() => {
  'use strict';

  let activeTenantId = '';
  let activeWebhookId = '';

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

  function populateTenantSelect(tenants) {
    const sel = document.getElementById('wh-tenant');
    if (!sel) return;
    while (sel.firstChild) sel.removeChild(sel.firstChild);
    for (const t of tenants) {
      const opt = document.createElement('option');
      opt.value = t.tenantId;
      opt.textContent = `${t.organizationName} (${t.tenantId})`;
      sel.appendChild(opt);
    }
    if (activeTenantId && tenants.some((t) => t.tenantId === activeTenantId)) {
      sel.value = activeTenantId;
    } else if (tenants[0]) {
      activeTenantId = tenants[0].tenantId;
      sel.value = activeTenantId;
    }
  }

  async function hydratePortal() {
    try {
      const [overview, store] = await Promise.all([
        api('/api/v1.1/tenants'),
        api('/api/store/submission-packet'),
      ]);
      const tEl = document.getElementById('kpi-portal-tenants');
      const iEl = document.getElementById('kpi-portal-isolation');
      const wEl = document.getElementById('kpi-portal-webhooks');
      if (tEl) tEl.textContent = `${overview.totalTenants} Workspaces`;
      if (iEl) iEl.textContent = overview.zeroCrossTenantLeakageVerified ? '0 Collisions' : 'ALERT';
      if (wEl) wEl.textContent = `${overview.webhooks.length} Active`;
      populateTenantSelect(overview.tenants);

      const outT = document.getElementById('out-pt-tenant');
      if (outT) {
        outT.textContent = overview.tenants
          .map(
            (t) =>
              `[${t.tenantId}] ${t.organizationName} (${t.tierId} · ${t.quotaRpm} RPM)\n` +
              `  Ring Salt: ${t.ringSaltHex} | Domain: ${t.customDomain || 'none'} ` +
              `(DNS Verified=${Boolean(t.dnsVerificationRecord?.verified)})`,
          )
          .join('\n\n');
      }

      const outStore = document.getElementById('out-store-packet');
      if (outStore && store.appleAppStore) {
        outStore.textContent =
          `BUNDLE ID: ${store.bundleId} | RELEASE: v${store.releaseVersion}\n` +
          `APPLE APP STORE: "${store.appleAppStore.appName}" (${store.appleAppStore.appName.length}/30) | "${store.appleAppStore.subtitle}" (${store.appleAppStore.subtitle.length}/30)\n` +
          `APPLE KEYWORDS (${store.appleAppStore.keywords.length}/100): ${store.appleAppStore.keywords}\n` +
          `PRIVACY: NSPrivacyTracking=${store.appleAppStore.nsPrivacyTracking} | Guideline 5.1.1(v) Deletion=${store.appleAppStore.accountDeletionCompliant511v} | Reviewer=${store.appleAppStore.reviewerDemoEntry}\n` +
          `GOOGLE PLAY: "${store.googlePlayStore.shortDescription}" (${store.googlePlayStore.shortDescription.length}/80) | Cleartext=${store.googlePlayStore.cleartextTrafficPermitted}\n` +
          `NATIVE ARTIFACTS: ${store.appleAppStore.nativeArtifact} | ${store.googlePlayStore.nativeArtifacts}`;
      }
    } catch (err) {
      const out = document.getElementById('out-pt-tenant');
      if (out) out.textContent = `Portal hydrate notice: ${err.message}`;
    }
  }

  document.getElementById('btn-pt-provision')?.addEventListener('click', async () => {
    const out = document.getElementById('out-pt-tenant');
    try {
      const ws = await api('/api/v1.1/tenants/provision', {
        method: 'POST',
        body: JSON.stringify({
          organizationName: document.getElementById('pt-org').value,
          customDomain: document.getElementById('pt-domain').value,
          niche: document.getElementById('pt-niche').value,
          tierId: document.getElementById('pt-tier').value,
        }),
      });
      activeTenantId = ws.tenantId;
      out.textContent =
        `PROVISIONED ${ws.tenantId} (${ws.organizationName})\n` +
        `RING SALT: ${ws.ringSaltHex} | QUOTA: ${ws.quotaRpm} RPM\n` +
        (ws.dnsVerificationRecord
          ? `DNS CNAME: ${ws.dnsVerificationRecord.cnameHost} -> ${ws.dnsVerificationRecord.cnameTarget}\nDNS TXT: ${ws.dnsVerificationRecord.txtHost} = ${ws.dnsVerificationRecord.txtValue}`
          : 'No custom domain set.');
      hydratePortal();
    } catch (err) {
      out.textContent = `Provision notice: ${err.message}`;
    }
  });

  document.getElementById('btn-pt-verify-dns')?.addEventListener('click', async () => {
    const out = document.getElementById('out-pt-tenant');
    const tid = document.getElementById('wh-tenant')?.value || activeTenantId;
    try {
      const r = await api('/api/v1.1/tenants/domain/verify', {
        method: 'POST',
        body: JSON.stringify({ tenantId: tid }),
      });
      out.textContent = `DNS VERIFIED=${r.verified} | ${r.reason}\nTLS PROFILE: ${r.tenant?.dnsVerificationRecord?.tlsPqcProfile || 'TLS1.3-X25519MLKEM768'}`;
      hydratePortal();
    } catch (err) {
      out.textContent = `DNS verify notice: ${err.message}`;
    }
  });

  document.getElementById('btn-wh-register')?.addEventListener('click', async () => {
    const out = document.getElementById('out-pt-webhook');
    try {
      const r = await api('/api/v1.1/alerts/webhooks/register', {
        method: 'POST',
        body: JSON.stringify({
          tenantId: document.getElementById('wh-tenant').value,
          channel: document.getElementById('wh-channel').value,
          url: document.getElementById('wh-url').value,
        }),
      });
      activeWebhookId = r.endpoint.webhookId;
      out.textContent =
        `REGISTERED ${r.endpoint.webhookId} (${r.endpoint.channel.toUpperCase()})\n` +
        `URL: ${r.endpoint.url}\nSIGNING KEY ID: ${r.endpoint.signingKeyId}`;
      hydratePortal();
    } catch (err) {
      out.textContent = `Webhook notice: ${err.message}`;
    }
  });

  document.getElementById('btn-wh-test')?.addEventListener('click', async () => {
    const out = document.getElementById('out-pt-webhook');
    if (!activeWebhookId) {
      out.textContent = 'Register an HTTPS webhook first before sending a signed test alert.';
      return;
    }
    try {
      const r = await api('/api/v1.1/alerts/webhooks/test', {
        method: 'POST',
        body: JSON.stringify({
          webhookId: activeWebhookId,
          severity: 'high',
          summary: 'Verified defamation review neutralized & ML-DSA-87 evidence archived.',
        }),
      });
      out.textContent =
        `DELIVERY ${r.deliveryId} | STATUS=${r.status.toUpperCase()} | SSRF CHECK=${r.ssrfCheckPassed}\n` +
        `HMAC HEADER: ${r.signedHeader.slice(0, 72)}…\nPAYLOAD SHA3: ${r.payloadSha3.slice(0, 44)}…`;
      hydratePortal();
    } catch (err) {
      out.textContent = `Dispatch notice: ${err.message}`;
    }
  });

  document.getElementById('btn-wh-ssrf')?.addEventListener('click', async () => {
    const out = document.getElementById('out-pt-webhook');
    try {
      await api('/api/v1.1/alerts/webhooks/register', {
        method: 'POST',
        body: JSON.stringify({
          tenantId: document.getElementById('wh-tenant').value,
          channel: 'generic_hmac',
          url: 'https://169.254.169.254/latest/meta-data/',
        }),
      });
      out.textContent = 'Unexpectedly allowed metadata URL';
    } catch (err) {
      out.textContent = `SSRF GUARD ENFORCED (HTTP 400): ${err.message}`;
    }
  });

  hydratePortal();
})();
