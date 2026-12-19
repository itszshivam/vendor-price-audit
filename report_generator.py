"""Create human-readable and machine-readable audit outputs."""
import csv
import json
from collections import Counter
from pathlib import Path


def generate_reports(findings, output_dir="reports"):
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    fields = ["invoice_id", "amendment_id", "po_id", "contract_id", "vendor_id", "category", "severity", "message", "sku", "change_pct"]
    with (folder / "findings.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)
    counts = Counter(x.get("severity", "unknown") for x in findings)
    categories = Counter(x.get("category", "unknown") for x in findings)
    lines = ["VENDOR WATCHDOG - AUDIT SUMMARY", "=" * 34,
             f"Total findings: {len(findings)}", "", "By severity:"]
    for level in ("high", "medium", "review", "info"):
        lines.append(f"  {level.title()}: {counts.get(level, 0)}")
    lines.extend(["", "By category:"])
    for name, count in sorted(categories.items()):
        lines.append(f"  {name}: {count}")
    lines.extend(["", "Note: Findings are rule-based flags requiring human review; they are not automatic proof of fraud or overbilling."])
    (folder / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder
