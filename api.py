"""FastAPI backend for Vendor Price Audit (extended with memory, metrics, disputes, and RBAC)."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from amendment_review import analyze_amendments
from CYBERSECURITY.approval_workflow import review_finding
from CYBERSECURITY.audit_logger import log_event, verify_logs
from CYBERSECURITY.evidence_generator import generate_evidence
from CYBERSECURITY.integrity_check import verify_contract
from data_loader import load_datasets
from data_standardizer import StandardizationError, standardize_datasets
from data_validator import validate_datasets
from discrepancy_engine import analyze_discrepancies
from dispute_email import generate_dispute_email, load_disputes, save_disputes
from hindsight_memory import HindsightMemory
from fastapi.responses import JSONResponse
from metrics import build_vendor_detail, build_vendor_evidence_packet, compute_enriched_data, load_workspace_snapshot
from report_generator import generate_reports
from state_store import get_scan_state, record_scan_state

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data" / "full"
OUTPUT_DIR = ROOT / "reports"
INVOICES_FILE = DATA_DIR / "invoices.json"

app = FastAPI(title="Vendor Price Audit API", version="2.0.0")
screening_lock = threading.Lock()


class InvoiceLine(BaseModel):
    model_config = ConfigDict(extra="allow")

    sku: str
    unit: str
    quantity: float = Field(gt=0)
    unit_price: float = Field(ge=0)


class InvoiceRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    invoice_id: str
    vendor_id: str
    contract_id: str
    po_id: str
    invoice_date: str
    currency: str
    lines: list[InvoiceLine] = Field(min_length=1)
    fees: list[dict[str, Any]] = Field(default_factory=list)
    subtotal: float | None = None
    total: float | None = None
    incoterm: str | None = None
    payment_terms_days: int | None = None


class DisputeDraftRequest(BaseModel):
    ref_id: str
    tactic: str | None = None
    sender_name: str = "Dana Whitfield"
    company_name: str = "Halvorsen Foods"


class DisputeOutcomeRequest(BaseModel):
    dispute_id: str
    outcome: str
    amount_recovered: float = 0.0
    notes: str = ""
    contact_name: str = ""


class ReviewRequest(BaseModel):
    finding_id: str
    decision: str
    role: str = "manager"
    user_id: str = "dana.whitfield"
    remarks: str = ""


def read_invoices():
    return json.loads(INVOICES_FILE.read_text(encoding="utf-8"))


def write_invoices(records):
    temp_file = INVOICES_FILE.with_suffix(".json.tmp")
    temp_file.write_text(json.dumps(records, indent=2), encoding="utf-8")
    temp_file.replace(INVOICES_FILE)


@app.get("/api/health")
def health():
    mem = HindsightMemory()
    return {
        "status": "ok",
        "service": "Vendor Price Audit API",
        "memory_mode": mem.mode,
        "memory_mode_label": mem.mode_label,
    }


@app.get("/api/dashboard")
def get_dashboard():
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    mem = HindsightMemory()
    return {
        "summary": enriched["summary"],
        "monthly_overcharge": enriched["monthly_overcharge"],
        "top_vendors": enriched["top_vendors"],
        "alerts": enriched["alerts"][:60],
        "fair_changes": enriched["fair_changes"],
        "amendments": enriched["amendments"],
        "memory": mem.status(),
        "scan": get_scan_state(OUTPUT_DIR),
    }


@app.get("/api/vendors/{vendor_id}/evidence")
def get_vendor_evidence(vendor_id: str):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    mem = HindsightMemory()
    bundle = build_vendor_evidence_packet(vendor_id, snapshot, enriched, mem.get_vendor_learning_summary(vendor_id))
    if not bundle:
        raise HTTPException(status_code=404, detail="Vendor not found.")
    return JSONResponse(
        content=bundle,
        headers={"Content-Disposition": f'attachment; filename="evidence_{vendor_id}.json"'},
    )


@app.post("/api/scan/run")
def run_trend_scan():
    import time
    t0 = time.time()
    datasets = load_datasets(DATA_DIR)
    standardized = standardize_datasets(datasets)
    findings = analyze_discrepancies(standardized)
    findings.extend(analyze_amendments(datasets.get("amendments", []), standardized.get("contracts", [])))
    out = generate_reports(findings, OUTPUT_DIR)
    generate_evidence(out)
    snap = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enr = compute_enriched_data(snap)
    drifts = sum(1 for f in findings if f.get("category") == "cumulative_price_drift")
    scan = record_scan_state(
        OUTPUT_DIR,
        duration_ms=int((time.time() - t0) * 1000),
        findings_count=len(findings),
        drifts_count=drifts,
        fair_changes_count=len(enr["fair_changes"]),
        trigger="manual_api",
    )
    log_event("api", "TREND_SCAN_COMPLETED", {"findings": len(findings), "drifts": drifts})
    return scan


@app.get("/api/vendors")
def get_vendors():
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    return {"vendors": enriched["vendors"]}


@app.get("/api/vendors/{vendor_id}")
def get_vendor(vendor_id: str):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    detail = build_vendor_detail(vendor_id, snapshot, enriched)
    if not detail:
        raise HTTPException(status_code=404, detail="Vendor not found.")
    mem = HindsightMemory()
    detail["memory_summary"] = mem.get_vendor_learning_summary(vendor_id)
    detail["memories"] = mem.list_vendor_memories(vendor_id, limit=25)
    return detail


@app.get("/api/memory/status")
def memory_status():
    return HindsightMemory().status()


@app.get("/api/memory/compare/{vendor_id}")
def memory_compare(vendor_id: str):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    vendor = next((v for v in enriched["vendors"] if v["vendor_id"] == vendor_id), None)
    if not vendor:
        raise HTTPException(status_code=404, detail="Vendor not found.")
    contract = next((c for c in snapshot["contracts"] if (c.get("vendor") or {}).get("vendor_id") == vendor_id), None)
    latest = next((a for a in enriched["alerts"] if a.get("vendor_id") == vendor_id), None)
    return HindsightMemory().compare_with_without_memory(
        vendor_id,
        vendor_name=vendor["name"],
        contract=contract,
        latest_finding=latest,
        vendor_invoice_count=vendor["invoice_count"],
        vendor_overcharge_usd=vendor["total_overcharge_usd"],
    )


@app.post("/api/memory/sync")
def memory_sync(push_remote: bool = False):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    return HindsightMemory().sync_operational_data(
        snapshot["contracts"],
        snapshot["invoices"],
        snapshot["findings"],
        snapshot["amendments"],
        seed_remote=push_remote,
    )


@app.get("/api/disputes")
def list_disputes():
    return {"disputes": load_disputes(OUTPUT_DIR / "disputes.json")}


@app.post("/api/disputes/draft")
def draft_dispute(payload: DisputeDraftRequest):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    matches = [a for a in enriched["alerts"] if a.get("invoice_id") == payload.ref_id or a.get("amendment_id") == payload.ref_id]
    if not matches:
        raise HTTPException(status_code=404, detail="No findings found for that invoice or amendment ID.")
    first = matches[0]
    vendor_id = first["vendor_id"]
    contract = next((c for c in snapshot["contracts"] if c.get("contract_id") == first.get("contract_id")), None)
    draft = generate_dispute_email(
        vendor_id=vendor_id,
        vendor_name=first.get("vendor_name", vendor_id),
        contract=contract,
        ref_id=payload.ref_id,
        findings=matches,
        memory=HindsightMemory(),
        tactic=payload.tactic,
        sender_name=payload.sender_name,
        company_name=payload.company_name,
    )
    log_event("api", "DISPUTE_EMAIL_DRAFTED", {
        "dispute_id": draft["dispute_id"],
        "invoice_id": payload.ref_id,
        "vendor_id": vendor_id,
        "tactic": draft["tactic"],
    })
    return draft


@app.post("/api/disputes/outcome")
def record_outcome(payload: DisputeOutcomeRequest):
    path = OUTPUT_DIR / "disputes.json"
    disputes = load_disputes(path)
    target = next((d for d in disputes if d.get("dispute_id") == payload.dispute_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Dispute not found.")
    target["status"] = "resolved"
    target["outcome"] = payload.outcome
    target["amount_recovered"] = round(float(payload.amount_recovered), 2)
    target["notes"] = payload.notes
    save_disputes(disputes, path)
    mem_res = HindsightMemory().record_dispute_outcome(
        vendor_id=target["vendor_id"],
        vendor_name=target["vendor_name"],
        invoice_id=target["invoice_id"],
        tactic=target["tactic"],
        outcome=payload.outcome,
        amount_recovered=payload.amount_recovered,
        notes=payload.notes,
        contact_name=payload.contact_name,
    )
    log_event("api", "DISPUTE_OUTCOME_RECORDED", {
        "dispute_id": payload.dispute_id,
        "outcome": payload.outcome,
        "amount_recovered": payload.amount_recovered,
    })
    return {"dispute": target, "memory": mem_res}


@app.post("/api/findings/review")
def api_review_finding(payload: ReviewRequest):
    snapshot = load_workspace_snapshot(DATA_DIR, OUTPUT_DIR)
    enriched = compute_enriched_data(snapshot)
    target = next((a for a in enriched["alerts"] if a.get("finding_id") == payload.finding_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="Finding not found.")
    raw_finding = next(
        (f for f in snapshot["findings"] if f.get("invoice_id") == target.get("invoice_id") and f.get("category") == target.get("category") and f.get("sku") == target.get("sku")),
        None,
    )
    if not raw_finding:
        raise HTTPException(status_code=404, detail="Raw finding record not found.")
    ok, message = review_finding(
        {"user_id": payload.user_id, "role": payload.role},
        raw_finding,
        payload.decision,
        payload.remarks,
    )
    if not ok:
        raise HTTPException(status_code=403 if "permission" in message.lower() else 409, detail=message)
    return {"success": True, "message": message}


@app.get("/api/security/status")
def security_status():
    return {
        "audit_log_valid": verify_logs(),
        "contract_integrity_valid": verify_contract(DATA_DIR),
    }


@app.post("/api/invoices/screen")
def screen_invoice(payload: InvoiceRequest):
    invoice = payload.model_dump(exclude_none=True)
    with screening_lock:
        if not verify_logs():
            raise HTTPException(status_code=503, detail="Audit log integrity check failed.")
        if not verify_contract(DATA_DIR):
            raise HTTPException(status_code=503, detail="Contract integrity check failed.")

        datasets = load_datasets(DATA_DIR)
        if any(x.get("invoice_id") == invoice["invoice_id"] for x in datasets["invoices"]):
            raise HTTPException(status_code=409, detail="Invoice ID already exists.")

        old_invoices = datasets["invoices"]
        datasets["invoices"] = old_invoices + [invoice]
        errors, warnings = validate_datasets(datasets)
        if errors:
            raise HTTPException(status_code=422, detail={"message": "Invoice validation failed.", "errors": errors})

        try:
            standardized = standardize_datasets(datasets)
            findings = analyze_discrepancies(standardized)
            findings.extend(analyze_amendments(
                datasets.get("amendments", []), standardized.get("contracts", [])
            ))
        except (StandardizationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc))

        write_invoices(datasets["invoices"])
        try:
            output = generate_reports(findings, OUTPUT_DIR)
            generate_evidence(output)
            mem = HindsightMemory()
            invoice_findings = [f for f in findings if f.get("invoice_id") == invoice["invoice_id"]]
            for f in invoice_findings:
                mem.retain(
                    f"[{f.get('severity', '').upper()} / {f.get('category')}] on {invoice['invoice_id']} ({invoice['contract_id']}): {f.get('message')}",
                    vendor_id=invoice["vendor_id"],
                    category="violation",
                    event_date=invoice["invoice_date"],
                    metadata={"invoice_id": invoice["invoice_id"], "category": f.get("category")},
                )
            log_event("api", "INVOICE_SCREENED", {
                "invoice_id": invoice["invoice_id"],
                "findings_generated": len(invoice_findings),
            })
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Invoice was saved but report generation failed: {exc}")

        severity_counts: dict[str, int] = {}
        for finding in invoice_findings:
            sev = finding.get("severity", "unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "success": True,
            "invoice_id": invoice["invoice_id"],
            "status": "flagged" if invoice_findings else "clear",
            "total_findings": len(invoice_findings),
            "severity_summary": severity_counts,
            "findings": invoice_findings,
            "warnings": warnings,
        }


@app.get("/api/findings")
def get_findings():
    path = OUTPUT_DIR / "findings.json"
    if not path.exists():
        return {"findings": []}
    return {"findings": json.loads(path.read_text(encoding="utf-8"))}


@app.get("/api/reports/summary")
def get_summary():
    path = OUTPUT_DIR / "summary.txt"
    if not path.exists():
        return {"summary": "No screening report has been generated yet."}
    return {"summary": path.read_text(encoding="utf-8")}


@app.get("/api/invoices/{invoice_id}")
def get_invoice(invoice_id: str):
    for invoice in read_invoices():
        if invoice.get("invoice_id") == invoice_id:
            return invoice
    raise HTTPException(status_code=404, detail="Invoice not found.")
