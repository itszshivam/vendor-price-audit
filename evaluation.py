"""Separate evaluation utility. Reads ground_truth only here, never in runtime detection."""
import argparse, json
from pathlib import Path
from collections import Counter
from data_loader import load_datasets
from data_validator import validate_datasets
from data_standardizer import standardize_datasets
from discrepancy_engine import analyze_discrepancies
from amendment_review import analyze_amendments


def evaluate(data_dir, ground_truth_path, output_dir):
    raw = load_datasets(data_dir)
    errors, warnings = validate_datasets(raw)
    if errors:
        raise SystemExit("Input validation failed:\n- " + "\n- ".join(errors))
    standardized = standardize_datasets(raw)
    findings = analyze_discrepancies(standardized)
    findings.extend(analyze_amendments(raw.get("amendments", []), standardized.get("contracts", [])))
    truth = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
    labels = {x["invoice_id"]: x for x in truth["invoice_labels"]}
    # Only invoice-level high/medium findings count as positive predictions.
    predicted = {f.get("invoice_id") for f in findings if f.get("invoice_id") and f.get("severity") in {"high", "medium"}}
    actual = {iid for iid, x in labels.items() if x.get("is_violation")}
    universe = set(labels)
    tp, fp, fn, tn = len(predicted & actual), len(predicted - actual), len(actual - predicted), len(universe - predicted - actual)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    confusion = {"true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn}
    scenario_stats = {}
    for scenario in sorted({x.get("injected_scenario", "unknown") for x in labels.values()}):
        ids = {iid for iid, x in labels.items() if x.get("injected_scenario") == scenario}
        truth_ids = ids & actual; pred_ids = ids & predicted
        scenario_stats[scenario] = {"invoices": len(ids), "actual_violations": len(truth_ids), "detected": len(pred_ids), "missed": len(truth_ids - pred_ids), "false_alerts": len(pred_ids - truth_ids)}
    result = {
        "dataset": str(data_dir), "ground_truth": str(ground_truth_path),
        "invoice_count": len(universe), "finding_count": len(findings),
        "confusion_matrix": confusion,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "scenario_breakdown": scenario_stats,
        "definition": "An invoice is predicted positive if it has at least one high- or medium-severity invoice finding. This is a screening metric, not a legal conclusion.",
        "warnings": warnings,
    }
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["VENDOR WATCHDOG - GROUND TRUTH EVALUATION", "=" * 43,
        f"Invoices: {len(universe)}", f"Findings: {len(findings)}", "",
        f"Precision: {precision:.1%}", f"Recall: {recall:.1%}", f"F1: {f1:.1%}", "",
        "Confusion matrix:"]
    lines += [f"  {k.replace('_', ' ').title()}: {v}" for k, v in confusion.items()]
    lines += ["", "Scenario breakdown:"]
    for name, stats in scenario_stats.items():
        lines.append(f"  {name}: {stats['detected']}/{stats['actual_violations']} violations detected; {stats['false_alerts']} false alerts")
    (out / "evaluation.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate Vendor Watchdog against separate ground-truth labels")
    parser.add_argument("--data", default="data/test_small")
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--output", default="evaluation_results")
    args = parser.parse_args()
    result = evaluate(args.data, args.ground_truth, args.output)
    print(f"Precision: {result['precision']:.1%} | Recall: {result['recall']:.1%} | F1: {result['f1']:.1%}")
    print(f"Evaluation report: {Path(args.output).resolve()}")
