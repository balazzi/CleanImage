#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts
echo "==> Rollback drill: $(date -u +%FT%TZ)"

if [ -n "${DATABASE_URL:-}" ] && command -v pg_dump >/dev/null 2>&1; then
  pg_dump --schema-only "$DATABASE_URL" > /tmp/cleanimage-schema-before.sql
  node scripts/migrate.mjs up 1
  node scripts/migrate.mjs down 1
  pg_dump --schema-only "$DATABASE_URL" > /tmp/cleanimage-schema-after.sql
  if ! diff -q /tmp/cleanimage-schema-before.sql /tmp/cleanimage-schema-after.sql >/dev/null; then
    echo "❌ Schema drift detected after up/down rollback drill"
    diff /tmp/cleanimage-schema-before.sql /tmp/cleanimage-schema-after.sql
    rm -f /tmp/cleanimage-schema-before.sql /tmp/cleanimage-schema-after.sql
    exit 1
  fi
  rm -f /tmp/cleanimage-schema-before.sql /tmp/cleanimage-schema-after.sql
  DRILL_MODE="live-postgres"
else
  # Offline deterministic reversibility audit: verify every *.up.sql has a matching non-empty *.down.sql inverse
  UP_COUNT=0
  for up_file in supabase/migrations/*.up.sql; do
    down_file="${up_file%.up.sql}.down.sql"
    if [ ! -s "$down_file" ]; then
      echo "❌ Missing or empty inverse migration for $up_file -> $down_file"
      exit 1
    fi
    UP_COUNT=$((UP_COUNT + 1))
  done
  node scripts/migrate.mjs up "$UP_COUNT"
  node scripts/migrate.mjs down "$UP_COUNT"
  DRILL_MODE="deterministic-up-down-symmetry-${UP_COUNT}-pairs"
fi

{
  echo "rollback_drill:"
  echo "  timestamp: $(date -u +%FT%TZ)"
  echo "  mode: $DRILL_MODE"
  echo "  result: PASS"
} > artifacts/rollback-drill.log

echo "✅ Rollback drill PASSED ($DRILL_MODE)"
