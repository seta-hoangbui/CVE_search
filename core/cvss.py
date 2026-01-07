def extract_cvss(metrics: dict):
    if not metrics:
        return None

    for key in ["cvssMetricV31", "cvssMetricV30"]:
        if key in metrics and metrics[key]:
            return metrics[key][0]["cvssData"].get("baseScore")

    if "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
        return metrics["cvssMetricV2"][0]["cvssData"].get("baseScore")

    return None