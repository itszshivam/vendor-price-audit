"""Vendor Price Audit — Main Application & Execution Pipeline (Member 4).

Connects all team deliverables:
  - Data Loading, Validation & Standardization (data_loader, data_validator, data_standardizer)
  - Discrepancy Detection, Contract Interpretation & Amendment Review
  - Evaluation (evaluation.py, kept separate from runtime detection)
  - Cybersecurity (SHA-256 contract integrity, hash-chained audit log, evidence packets, RBAC)
  - Hindsight Persistent Agent Memory (hindsight_memory.py)
  - Supplier Dispute Email Generator (dispute_email.py)
  - Interactive Dashboard (dashboard.py)

Usage examples (Band AI Desktop & CLI friendly):
  python main.py                                    # Run batch audit + memory sync + reports
  python main.py --mode batch --data data/test_small --output reports_test
  python main.py --mode interactive                 # Prompt for a new invoice (teammate flow)
  python main.py --mode dashboard                   # Launch web dashboard (zero extra deps)
  python main.py --mode api                         # Launch FastAPI server (requires fastapi/uvicorn)
  python main.py --mode dispute --invoice V032-INV-00004
  python main.py --mode sync-memory --push-remote   # Sync history into Hindsight Cloud/OSS
  python main.py --mode compare --vendor V001       # Show With vs Without Memory output
  python main.py --mode evaluate                    # Run ground-truth evaluation
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from amendment_review import analyze_amendments
from contract_interpreter import interpret_contract
from CYBERSECURITY.audit_logger import log_event, verify_logs
from CYBERSECURITY.evidence_generator import generate_evidence
from CYBERSECURITY.integrity_check import verify_contract
from data_loader import DataLoadError, load_datasets
from data_standardizer import StandardizationError, standardize_datasets
from data_validator import validate_datasets
from discrepancy_engine import analyze_discrepancies
from dispute_email import generate_dispute_email
from hindsight_memory import HindsightMemory, load_dotenv
from invoice_input import InvoiceInputError, insert_invoice, load_new_invoice
from metrics import compute_enriched_data, load_workspace_snapshot
from report_generator import generate_reports

load_dotenv()
PROJECT_ROOT = Path(__file__).resolve().parent


def run_pipeline(
    data_dir: str = "data/full",
    output_dir: str = "reports",
    *,
    interactive: bool = False,
    sync_memory: bool = True,
    push_remote: bool = False,
) -> int:
    """Execute the full security-verified screening pipeline."""
    print("\n========== VENDOR PRICE AUDIT — SECURITY CHECKS ==========")
    if not verify_logs():
        print("SECURITY STOP: Audit log integrity check failed.")
        return 2

    if not verify_contract(data_dir):
        print("SECURITY STOP: Contract integrity check failed.")
        try:
            log_event("system", "CONTRACT_INTEGRITY_FAILURE", {"data_dir": data_dir})
        except Exception as exc:
            print(f"Could not record security failure: {exc}")
        return 2

    try:
        log_event("system", "PIPELINE_STARTED", {
            "data_dir": data_dir,
            "output_dir": output_dir,
            "mode": "interactive" if interactive else "batch",
        })
        raw = load_datasets(data_dir)
    except DataLoadError as exc:
        print(f"DATA LOADING FAILED: {exc}")
        log_event("system", "PIPELINE_FAILED", {"stage": "data_loading", "error": str(exc)})
        return 1

    if interactive:
        try:
            new_invoice = load_new_invoice()
            raw = insert_invoice(raw, new_invoice)
        except InvoiceInputError as exc:
            print(f"INVOICE INPUT FAILED: {exc}")
            log_event("system", "PIPELINE_FAILED", {"stage": "invoice_input", "error": str(exc)})
            return 1
        except (KeyboardInterrupt, EOFError):
            print("\nInvoice entry cancelled.")
            return 1

    errors, warnings = validate_datasets(raw)
    print("\n========== VENDOR PRICE AUDIT — PIPELINE ==========")
    for key in ("contracts", "invoices", "purchase_orders", "amendments"):
        print(f"{key.replace('_', ' ').title()}: {len(raw[key])}")

    for warning in warnings:
        print(f"WARNING: {warning}")

    if errors:
        print("\nVALIDATION FAILED:")
        for error in errors:
            print(f"- {error}")
        log_event("system", "PIPELINE_FAILED", {"stage": "validation", "errors": errors})
        return 1

    try:
        standardized = standardize_datasets(raw)
    except StandardizationError as exc:
        print(f"STANDARDIZATION FAILED: {exc}")
        log_event("system", "PIPELINE_FAILED", {"stage": "standardization", "error": str(exc)})
        return 1

    findings = analyze_discrepancies(standardized)
    findings.extend(analyze_amendments(
        raw.get("amendments", []),
        standardized.get("contracts", []),
    ))

    output = generate_reports(findings, output_dir)

    interpretations = [
        {"contract_id": contract.get("contract_id"), **interpret_contract(contract)}
        for contract in raw.get("contracts", [])
    ]
    (output / "contract_interpretations.json").write_text(
        json.dumps(interpretations, indent=2), encoding="utf-8"
    )

    evidence_file = generate_evidence(output)

    mem_stats = None
    if sync_memory:
        memory = HindsightMemory()
        mem_stats = memory.sync_operational_data(
            standardized.get("contracts", []),
            standardized.get("invoices", []),
            findings,
            raw.get("amendments", []),
            seed_remote=push_remote,
        )
        print(f"Hindsight memory: {mem_stats['mode_label']} | +{mem_stats['added']} new ({mem_stats['total_memories']} total)")

    log_event("system", "PIPELINE_COMPLETED", {
        "data_dir": data_dir,
        "invoices_analyzed": len(standardized["invoices"]),
        "findings_generated": len(findings),
        "evidence_file": str(evidence_file),
        "memory_mode": mem_stats["mode"] if mem_stats else "skipped",
    })

    snapshot = load_workspace_snapshot(data_dir, output_dir)
    enriched = compute_enriched_data(snapshot)
    s = enriched["summary"]
    print("\nPipeline completed successfully.")
    print(f"Invoices analyzed : {s['total_invoices']} ({s['flagged_invoices']} flagged, {s['clean_invoices']} clean)")
    print(f"Findings generated: {s['total_findings']} ({s['high_severity']} high, {s['medium_severity']} medium, {s['review_severity']} review)")
    print(f"Overcharge exposure: ${s['total_overcharge_usd']:,.2f} USD across {s['flagged_vendors']} vendors")
    print(f"Reports saved in  : {output.resolve()}")
    return 0


def run_dispute_cli(invoice_id: str, data_dir: str, output_dir: str, tactic: str | None) -> int:
    snapshot = load_workspace_snapshot(data_dir, output_dir)
    enriched = compute_enriched_data(snapshot)
    matches = [a for a in enriched["alerts"] if a.get("invoice_id") == invoice_id or a.get("amendment_id") == invoice_id]
    if not matches:
        print(f"No findings found for reference '{invoice_id}'.")
        return 1
    first = matches[0]
    vendor_id = first.get("vendor_id")
    contract = next((c for c in snapshot["contracts"] if c.get("contract_id") == first.get("contract_id")), None)
    memory = HindsightMemory()
    draft = generate_dispute_email(
        vendor_id=vendor_id,
        vendor_name=first.get("vendor_name", vendor_id),
        contract=contract,
        ref_id=invoice_id,
        findings=matches,
        memory=memory,
        tactic=tactic,
    )
    log_event("cli", "DISPUTE_EMAIL_DRAFTED", {
        "dispute_id": draft["dispute_id"],
        "invoice_id": invoice_id,
        "vendor_id": vendor_id,
        "tactic": draft["tactic"],
        "generator": draft["generator"],
    })
    print("\n========== GENERATED DISPUTE EMAIL ==========")
    print(f"Dispute ID : {draft['dispute_id']}")
    print(f"Generator  : {draft['generator']} | Memory: {draft['memory_mode']}")
    print(f"Tactic     : {draft['tactic']} (recommended: {draft['recommended_tactic']})")
    print(f"Reason     : {draft['recommendation_reason']}")
    print(f"Subject    : {draft['subject']}")
    print("-" * 60)
    print(draft["body"])
    return 0


def run_compare_cli(vendor_id: str, data_dir: str, output_dir: str) -> int:
    snapshot = load_workspace_snapshot(data_dir, output_dir)
    enriched = compute_enriched_data(snapshot)
    vendor = next((v for v in enriched["vendors"] if v["vendor_id"] == vendor_id), None)
    if not vendor:
        print(f"Vendor '{vendor_id}' not found.")
        return 1
    contract = next((c for c in snapshot["contracts"] if (c.get("vendor") or {}).get("vendor_id") == vendor_id), None)
    latest_finding = next((a for a in enriched["alerts"] if a.get("vendor_id") == vendor_id), None)
    memory = HindsightMemory()
    comp = memory.compare_with_without_memory(
        vendor_id,
        vendor_name=vendor["name"],
        contract=contract,
        latest_finding=latest_finding,
        vendor_invoice_count=vendor["invoice_count"],
        vendor_overcharge_usd=vendor["total_overcharge_usd"],
    )
    print(json.dumps(comp, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Vendor Price Audit — Main Application")
    parser.add_argument(
        "--mode",
        choices=("batch", "interactive", "dashboard", "api", "dispute", "sync-memory", "compare", "evaluate"),
        default="batch",
        help="Execution mode (default: batch, non-interactive)",
    )
    parser.add_argument("--data", default="data/full", help="Dataset folder (default: data/full)")
    parser.add_argument("--output", default="reports", help="Output folder (default: reports)")
    parser.add_argument("--invoice", default=None, help="Invoice or amendment ID for --mode dispute")
    parser.add_argument("--vendor", default="V001", help="Vendor ID for --mode compare")
    parser.add_argument("--tactic", choices=("collaborative", "firm", "escalation"), default=None)
    parser.add_argument("--host", default="127.0.0.1", help="Host for dashboard/api mode")
    parser.add_argument("--port", type=int, default=8500, help="Port for dashboard mode")
    parser.add_argument("--push-remote", action="store_true", help="Push seeded memories to live Hindsight Cloud/OSS")
    parser.add_argument("--no-memory", action="store_true", help="Skip Hindsight memory sync in batch mode")
    args = parser.parse_args()

    if args.mode == "batch":
        return run_pipeline(args.data, args.output, interactive=False, sync_memory=not args.no_memory, push_remote=args.push_remote)

    if args.mode == "interactive":
        return run_pipeline(args.data, args.output, interactive=True, sync_memory=not args.no_memory, push_remote=args.push_remote)

    if args.mode == "dashboard":
        from dashboard import run_server
        run_server(host=args.host, port=args.port, data_dir=args.data, output_dir=args.output)
        return 0

    if args.mode == "api":
        cmd = [sys.executable, "-m", "uvicorn", "api:app", "--host", args.host, "--port", str(args.port or 8000), "--reload"]
        return subprocess.call(cmd, cwd=str(PROJECT_ROOT))

    if args.mode == "dispute":
        if not args.invoice:
            print("ERROR: --invoice <ID> is required for --mode dispute")
            return 1
        return run_dispute_cli(args.invoice, args.data, args.output, args.tactic)

    if args.mode == "sync-memory":
        snapshot = load_workspace_snapshot(args.data, args.output)
        memory = HindsightMemory()
        stats = memory.sync_operational_data(
            snapshot["contracts"],
            snapshot["invoices"],
            snapshot["findings"],
            snapshot["amendments"],
            seed_remote=args.push_remote,
        )
        print(json.dumps(stats, indent=2))
        return 0

    if args.mode == "compare":
        return run_compare_cli(args.vendor, args.data, args.output)

    if args.mode == "evaluate":
        gt = "evaluation/ground_truth/test_small/ground_truth.json" if "test_small" in args.data else "evaluation/ground_truth/full/ground_truth.json"
        out = "eval_test_small" if "test_small" in args.data else "eval_full"
        return subprocess.call([sys.executable, "evaluation.py", "--data", args.data, "--ground-truth", gt, "--output", out], cwd=str(PROJECT_ROOT))

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
