import json
import argparse
import os


def software_matches(cve, software: str) -> bool:
    sw = software.lower()

    vendor = (cve.get("vendor") or "").lower()
    product = (cve.get("product") or "").lower()
    version = (cve.get("version") or "").lower()
    if vendor and vendor not in sw:
        return False
    if product and product not in sw:
        return False
    if version in ("all", "unknown", ""):
        return True
    if version in sw:
        return True
    return False

def main():
    parser = argparse.ArgumentParser("Phase 4 – Asset-Aware Triage")
    parser.add_argument(
        "--risk",
        default="analysis/phase3_risk.json",
        help="Phase 3 risk JSON"
    )
    parser.add_argument(
        "--inventory",
        default="inventory.json",
        help="Asset inventory JSON"
    )
    args = parser.parse_args()
    with open(args.risk, "r") as f:
        risks = json.load(f)
    with open(args.inventory, "r") as f:
        inventory = json.load(f)
    result = {}
    for asset in inventory:
        host = asset["host"]
        softwares = asset.get("software", [])
        result[host] = []

        for sw in softwares:
            for cve in risks:
                if software_matches(cve, sw):
                    result[host].append({
                        "cve": cve["cve"],
                        "risk": cve["risk"],
                        "software": sw
                    })

    os.makedirs("analysis", exist_ok=True)
    out = "analysis/phase4_asset_impact.json"
    with open(out, "w") as f:
        json.dump(result, f, indent=2)

    print("[+] Phase 4 completed")
    print(f"    Output: {out}")

if __name__ == "__main__":
    main()