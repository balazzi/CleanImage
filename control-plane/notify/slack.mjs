#!/usr/bin/env node
export async function sendSlackAlert({ title, severity = 'warning', details = {} }) {
  const webhook = process.env.SLACK_WEBHOOK_URL;
  const payload = {
    text: `[CleanImage Control Plane][${severity.toUpperCase()}] ${title}`,
    attachments: [{ color: severity === 'critical' ? '#dc2626' : '#f59e0b', text: JSON.stringify(details) }],
  };
  if (!webhook) {
    return { delivered: false, mode: 'dry-run', payload };
  }
  const res = await fetch(webhook, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return { delivered: res.ok, mode: 'live-webhook', status: res.status };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const title = process.argv[2] ?? 'Control plane alert';
  const severity = process.argv[3] ?? 'warning';
  const out = await sendSlackAlert({ title, severity });
  console.log(JSON.stringify(out));
}
