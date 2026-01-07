# CVE Intelligence & Triage Pipeline

## Overview

This project implements a **local CVE intelligence and triage pipeline** designed to support vulnerability research and security operations workflows.

The pipeline ingests CVE data, normalizes and enriches vulnerabilities with contextual risk information, correlates them with internal assets, and produces actionable outputs for remediation prioritization.

The system is fully local, reproducible, and mirrors real-world vulnerability management pipelines used by security teams.

---

## High-Level Architecture

```
MongoDB (CVE datastore)
        |
        v
Phase 2  -> Raw CVE Snapshots (analysis/raw/)
        |
        v
Phase 3  -> Risk-Enriched CVEs (analysis/phase3_risk.*)
        |
        v
Phase 4  -> Asset Impact Mapping (analysis/phase4_asset_impact.json)
```

Each phase consumes the output of the previous phase, ensuring clear separation of concerns and traceability.

---

## Data Sources

### CVE Data
- CVE records are imported into MongoDB from **NVD JSON 2.0 feeds**
- MongoDB acts as the authoritative vulnerability datastore

### Asset Inventory
- A mock `inventory.json` file represents internal assets
- Each asset lists installed software in free-text form:
  ```
  vendor + product + version
  ```

---

## Phase Details

### Phase 1 — Environment Setup & Data Ingestion

**Objective**  
Prepare the local environment and ingest CVE data into a searchable datastore.

**Description**  
CVE data from NVD JSON 2.0 feeds is imported into MongoDB. MongoDB serves as the authoritative datastore for all vulnerability records used throughout the pipeline.

Redis is deployed alongside MongoDB for caching and future extensibility.

**Result**
- MongoDB populated with CVE records
- No file-based artifacts generated at this stage

---

### Phase 2 — CVE Query & Raw Snapshot Generation

**Objective**  
Query CVEs from MongoDB and generate immutable raw snapshots.

**Description**  
Phase 2 provides a CLI-based query interface supporting:
- Query by CVE ID
- Query by vendor
- Free-text search
- Date range filtering
- Minimum CVSS filtering

Each matching CVE is normalized into a consistent structure containing:
- CVE ID
- Vendor
- Product
- Affected version(s)
- CVSS v3 base score
- Published date
- Description

Vendor, product, and version are inferred using:
1. CPE data (authoritative source)
2. Vendor/product patterns in descriptions
3. Known open-source and enterprise heuristics

Each execution produces a **new raw snapshot file**. Snapshots are never overwritten.

**Artifacts**
```
analysis/raw/phase2_<query>_<timestamp>.json
```
```
[
  {
    "cve_id": "CVE-2024-4577",
    "vendor": "apache",
    "product": "apache",
    "version": "<=8.1.29",
    "cvss_v3": 9.8,
    "published_date": "2024-06-09",
    "description": "In PHP versions 8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8, when using Apache and PHP-CGI on Windows, if the system is set up to use certain code pages, Windows may use \"Best-Fit\" behavior to replace characters in command line given to Win32 API functions. PHP CGI module may misinterpret those characters as PHP options, which may allow a malicious user to pass options to PHP binary being run, and thus reveal the source code of scripts, run arbitrary PHP code on the server, etc."
  }
]
```
---

### Phase 3 — Risk Enrichment

**Objective**  
Enrich vulnerabilities with contextual risk information.

**Description**  
Phase 3 processes raw CVE snapshots and assigns risk classifications based on:
- CVSS v3 base score
- Exploitability indicators inferred from CVE descriptions
  (e.g., RCE, unauthenticated attack, command execution)

Each CVE is assigned a qualitative risk tag:
- CRITICAL
- HIGH
- MEDIUM
- LOW

Risk enrichment operates in **append mode**, allowing intelligence to accumulate over time.

**Artifacts**
```
analysis/phase3_risk.json
analysis/phase3_risk.csv
```
```
[
  {
    "cve": "CVE-2024-4577",
    "vendor": "apache",
    "product": "apache",
    "version": "<=8.1.29",
    "cvss": 9.8,
    "exploit": "yes",
    "risk": "CRITICAL"
  },
  {
    "cve": "CVE-2025-1097",
    "vendor": "nginx",
    "product": "nginx",
    "version": "unknown",
    "cvss": 8.8,
    "exploit": "yes",
    "risk": "HIGH"
  },
  {
    "cve": "CVE-2024-13869",
    "vendor": "nginx",
    "product": "nginx",
    "version": "unknown",
    "cvss": 7.2,
    "exploit": "yes",
    "risk": "HIGH"
  },
```
---

### Phase 4 — Asset-Aware Triage

**Objective**  
Identify which vulnerabilities affect which assets.

**Description**  
Phase 4 correlates risk-enriched CVEs with the internal asset inventory.

A CVE is considered applicable to an asset when:
- Vendor and product match installed software
- Version constraints are compatible (exact match or wildcard)

The output provides an asset-centric view of vulnerability exposure.
The set of host stored in inventory.json
```
[
  {
    "host": "web-01",
    "software": [
      "nginx 1.18.0",
      "openssl 1.1.1"
    ]
  },
  {
    "host": "fw-01",
    "software": [
      "fortinet fortios 7.2.4"
    ]
  },
  {
    "host": "router-01",
    "software": [
      "pfsense 2.7.2"
    ]
  }
]
```
**Artifact**
```
analysis/phase4_asset_impact.json
```
```
{
  "web-01": [
    {
      "cve": "CVE-2025-1097",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2024-13869",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2024-33452",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2025-1098",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2025-1974",
      "risk": "CRITICAL",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2025-24514",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2025-2787",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
    {
      "cve": "CVE-2025-46728",
      "risk": "HIGH",
      "software": "nginx 1.18.0"
    },
```
---

## Artifacts Summary

| Phase | Artifact | Description |
|------|--------|-------------|
| Phase 1 | MongoDB | Authoritative CVE datastore |
| Phase 2 | Raw JSON | Immutable CVE query snapshots |
| Phase 3 | JSON / CSV | Risk-enriched vulnerability intelligence |
| Phase 4 | JSON | Asset-specific vulnerability impact |

---

## Usage
Run docker compose to install MongoDB and Redis
```bash
docker compose up -d
```
Install python3.10 and install requiments
```bash
pip install -r requiments.txt
```

Run the full pipeline:

```bash
./run_pipeline.sh
```

Run individual phases:

```bash
python -m phase2.cve_query --vendor nginx --min-cvss 7 --days 365
python -m phase3.risk_enrich --input analysis/raw/phase2_*.json
python -m phase4.asset_triage
```

---

## Design Principles

- Separation of concerns
- Snapshot-based processing
- Append-only intelligence
- Auditability through persisted artifacts
- Extensible architecture

---

## Outcome

At the end of the pipeline, the system provides:
- A local CVE intelligence dataset
- Risk-ranked vulnerabilities
- Asset-specific impact mapping
- Clear inputs for remediation prioritization
