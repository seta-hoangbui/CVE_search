import argparse
import json
import csv
import os

def has_exploit(description: str) -> bool:
    if not description:
        return False

    keywords = [
        "remote code execution",
        "arbitrary code execution",
        "rce",
        "command execution",
        "unauthenticated attacker",
        "exploit",
        "proof of concept",
        "poc"
    ]

    desc_l = description.lower()
    return any(k in desc_l for k in keywords)

def classify_risk(cvss: float, exploit: bool) -> str:
    if cvss >= 9.0:
        return "CRITICAL" if exploit else "HIGH"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"

def load_existing(path):
    if not os.path.exists(path):
        return {}

    with open(path, "r") as f:
        data = json.load(f)

    # index by CVE ID
    return {item["cve"]: item for item in data}


def main():
    parser = argparse.ArgumentParser("Phase 3 – Risk Enrichment (Append Mode)")
    parser.add_argument(
        "--input",
        required=True,
        help="Raw Phase 2 JSON file (analysis/raw/phase2_*.json)"
    )
    args = parser.parse_args()
    with open(args.input, "r") as f:
        cves = json.load(f)

    os.makedirs("analysis", exist_ok=True)
    json_out = "analysis/phase3_risk.json"
    csv_out = "analysis/phase3_risk.csv"
    existing = load_existing(json_out)

    added = 0
    updated = 0

    for item in cves:
        cve_id = item.get("cve_id")
        if not cve_id:
            continue

        cvss = item.get("cvss_v3") or 0.0
        exploit = has_exploit(item.get("description", ""))
        risk = classify_risk(cvss, exploit)

        record = {
            "cve": cve_id,
            "vendor": item.get("vendor"),
            "product": item.get("product"),
            "version": item.get("version"),
            "cvss": cvss,
            "exploit": "yes" if exploit else "no",
            "risk": risk
        }

        if cve_id in existing:
            existing[cve_id] = record
            updated += 1
        else:
            existing[cve_id] = record
            added += 1

    merged = list(existing.values())

    with open(json_out, "w") as f:
        json.dump(merged, f, indent=2)
    with open(csv_out, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "cve", "vendor", "product", "version",
                "cvss", "exploit", "risk"
            ]
        )
        writer.writeheader()
        writer.writerows(merged)

    print("[+] Phase 3 completed (append mode)")
    print(f"    Added   : {added}")
    print(f"    Updated : {updated}")
    print(f"    JSON    : {json_out}")
    print(f"    CSV     : {csv_out}")


if __name__ == "__main__":
    main()