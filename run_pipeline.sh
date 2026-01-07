#!/usr/bin/env bash
set -euo pipefail

# ============================
# CONFIG – chỉnh ở đây
# ============================

PHASE2_ARGS="--vendor pfsense --min-cvss 7 --days 365"
INVENTORY_FILE="inventory.json"

# ============================
# Helpers
# ============================

log() {
  echo -e "\n[+] $1"
}

fail() {
  echo -e "\n[!] ERROR: $1"
  exit 1
}

# ============================
# Phase 2
# ============================

log "Running Phase 2 – CVE Query"
python -m phase2.cve_query $PHASE2_ARGS || fail "Phase 2 failed"

# find latest raw file
RAW_FILE=$(ls -t analysis/raw/phase2_*.json | head -n 1)

if [[ ! -f "$RAW_FILE" ]]; then
  fail "No Phase 2 raw output found"
fi

log "Phase 2 raw output: $RAW_FILE"

# ============================
# Phase 3
# ============================

log "Running Phase 3 – Risk Enrichment"
python -m phase3.risk_enrich --input "$RAW_FILE" || fail "Phase 3 failed"

# ============================
# Phase 4
# ============================

log "Running Phase 4 – Asset-Aware Triage"
python -m phase4.asset_triage \
  --risk analysis/phase3_risk.json \
  --inventory "$INVENTORY_FILE" || fail "Phase 4 failed"

log "Pipeline completed successfully 🎉"