#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

node control-plane/ingest/prometheus.mjs
node control-plane/ingest/sentry.mjs
node control-plane/ingest/stripe.mjs
node control-plane/ingest/cloudflare.mjs
node control-plane/ingest/merge.mjs
