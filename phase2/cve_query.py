import argparse
import json
import os
import re
from datetime import datetime, timedelta
from utils.mongo import get_db

def extract_cvss(metrics):
    try:
        return metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
    except Exception:
        return None

def infer_from_cpe(doc):
    conf = doc.get("configurations", {})
    nodes = conf.get("nodes", [])
    for node in nodes:
        for match in node.get("cpeMatch", []):
            cpe = match.get("criteria")
            if not cpe:
                continue

            parts = cpe.split(":")
            if len(parts) >= 6:
                vendor = parts[3]
                product = parts[4]
                version = parts[5] if parts[5] not in ("*", "") else "all"
                return vendor, product, version

    try:
        desc = doc["cve"]["descriptions"][0]["value"]
    except Exception:
        return "unknown", "unknown", "unknown"

    desc_l = desc.lower()

    enterprise = [
        "fortinet", "cisco", "palo alto", "juniper",
        "checkpoint", "vmware", "microsoft", "ibm"
    ]

    for v in enterprise:
        if v in desc_l:
            vendor = v.replace(" ", "")
            m = re.search(rf"{v}\s+([A-Za-z0-9\-]+)", desc, re.IGNORECASE)
            product = m.group(1) if m else vendor
            version = extract_version(desc_l)
            return vendor, product, version

    oss = ["pfsense", "openssl", "nginx", "apache", "linux"]
    for o in oss:
        if o in desc_l:
            return o, o, extract_version(desc_l)

    return "unknown", "unknown", "unknown"


def extract_version(desc_l):
    m = re.search(r"versions?\s+([0-9.]+)\s+(through|to)\s+([0-9.]+)", desc_l)
    if m:
        return f">={m.group(1)},<={m.group(3)}"

    m = re.search(r"before\s+([0-9.]+)", desc_l)
    if m:
        return f"<={m.group(1)}"

    return "unknown"

def build_query(args):
    query = {}

    if args.cve_id:
        query["cve.id"] = args.cve_id
        return query

    if args.vendor:
        query["$or"] = [
            {
                "configurations.nodes.cpeMatch.criteria": {
                    "$regex": f":{args.vendor}:",
                    "$options": "i"
                }
            },
            {
                "cve.descriptions.value": {
                    "$regex": args.vendor,
                    "$options": "i"
                }
            }
        ]

    if args.text:
        query["cve.descriptions.value"] = {
            "$regex": args.text,
            "$options": "i"
        }

    if args.days:
        since = (datetime.utcnow() - timedelta(days=args.days)).isoformat()
        query["cve.published"] = {"$gte": since}

    return query

def normalize(doc):
    cve = doc.get("cve", {})
    metrics = cve.get("metrics", {})

    description = None
    if cve.get("descriptions"):
        description = cve["descriptions"][0].get("value")

    vendor, product, version = infer_from_cpe(doc)

    return {
        "cve_id": cve.get("id"),
        "vendor": vendor,
        "product": product,
        "version": version,
        "cvss_v3": extract_cvss(metrics),
        "published_date": cve.get("published", "")[:10],
        "description": description
    }

def write_raw_output(items, args):
    os.makedirs("analysis/raw", exist_ok=True)
    date = datetime.utcnow().strftime("%Y-%m-%d")

    if args.cve_id:
        tag = f"cve_{args.cve_id}"
    elif args.vendor:
        tag = f"vendor_{args.vendor}"
    elif args.text:
        tag = "text_search"
    else:
        tag = "query"

    path = f"analysis/raw/phase2_{tag}_{date}.json"
    with open(path, "w") as f:
        json.dump(items, f, indent=2, ensure_ascii=False)

    print(f"[+] Phase 2 raw output written to: {path}")

def pretty_print(item):
    print("\n=== CVE DETAILS ===")
    print(f"CVE ID      : {item['cve_id']}")
    print(f"Vendor      : {item['vendor']}")
    print(f"Product     : {item['product']}")
    print(f"Version     : {item['version']}")
    print(f"CVSS v3     : {item['cvss_v3']}")
    print(f"Published   : {item['published_date']}")
    print("\nDescription:")
    print(item["description"])
    print("=" * 60)

def main():
    parser = argparse.ArgumentParser("Phase 2 – CVE Query Tool (FINAL + RAW)")

    parser.add_argument("--cve-id")
    parser.add_argument("--vendor")
    parser.add_argument("--text")
    parser.add_argument("--min-cvss", type=float, default=0.0)
    parser.add_argument("--days", type=int)
    parser.add_argument("--json", action="store_true")

    args = parser.parse_args()
    db = get_db()

    query = build_query(args)
    cursor = db.cves.find(query)

    results = []

    for doc in cursor:
        item = normalize(doc)

        if item["cvss_v3"] is not None and item["cvss_v3"] < args.min_cvss:
            continue
        results.append(item)

    if not results:
        print("No CVEs matched the query.")
        return

    for item in results:
        if args.json:
            print(json.dumps(item, indent=2, ensure_ascii=False))
        else:
            pretty_print(item)
    write_raw_output(results, args)


if __name__ == "__main__":
    main()