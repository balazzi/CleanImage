#!/usr/bin/env node
export async function triggerPagerDuty({ summary, severity = 'error', dedupKey, customDetails = {} }) {
  const routingKey = process.env.PAGERDUTY_ROUTING_KEY;
  const body = {
    routing_key: routingKey ?? 'offline-dry-run',
    event_action: 'trigger',
    dedup_key: dedupKey ?? `cleanimage-${Date.now()}`,
    payload: {
      summary,
      source: 'cleanimage-runtime-control-plane',
      severity,
      custom_details: customDetails,
    },
  };
  if (!routingKey) {
    return { delivered: false, mode: 'dry-run', dedupKey: body.dedup_key };
  }
  const res = await fetch('https://events.pagerduty.com/v2/enqueue', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { delivered: res.ok, mode: 'live-events-v2', status: res.status };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const summary = process.argv[2] ?? 'Control plane PagerDuty escalation';
  const out = await triggerPagerDuty({ summary });
  console.log(JSON.stringify(out));
}
