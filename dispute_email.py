"""Supplier dispute email generator grounded in contract clauses, evidence hashes, and Hindsight memory.

Uses Groq (openai/gpt-oss-120b or qwen/qwen3-32b) when GROQ_API_KEY is configured,
with a crisp, deterministic evidence-backed template fallback so drafts always work.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hindsight_memory import HindsightMemory, load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent
DISPUTES_FILE = PROJECT_ROOT / "reports" / "disputes.json"
GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"


def load_disputes(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or DISPUTES_FILE
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_disputes(records: list[dict[str, Any]], path: Path | None = None) -> Path:
    target = path or DISPUTES_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(target)
    return target


def _call_groq(prompt: str, system: str) -> tuple[str | None, str | None]:
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        return None, None
    model = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b").strip()
    payload = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    }
    req = urllib.request.Request(
        GROQ_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "VendorPriceAudit/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"].strip()
            return text, model
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, IndexError, TimeoutError, OSError, json.JSONDecodeError):
        return None, None


def _template_email(
    *,
    vendor_name: str,
    vendor_id: str,
    contract_id: str,
    ref_id: str,
    findings: list[dict[str, Any]],
    total_overcharge_usd: float,
    clause_excerpt: str,
    evidence_refs: list[str],
    tactic: str,
    memory_note: str,
    sender_name: str,
    company_name: str,
) -> tuple[str, str]:
    subject_prefix = {
        "collaborative": "Quick billing reconciliation",
        "firm": "Formal Billing Discrepancy Notice",
        "escalation": "URGENT: Contract Variance & Credit Note Request",
    }.get(tactic, "Billing Discrepancy Notice")

    subject = f"{subject_prefix} — {contract_id} / {ref_id} ({vendor_name})"

    opening = {
        "collaborative": (
            f"Hi {vendor_name} Accounts Receivable team,\n\n"
            f"Thank you for your continued partnership with {company_name}. During our automated "
            f"contract check on {ref_id}, we spotted a discrepancy against Agreement {contract_id} "
            f"and wanted to flag it quickly so we can clear it up before payment processing."
        ),
        "firm": (
            f"Dear {vendor_name} Accounts Receivable Team,\n\n"
            f"Pursuant to Master Supply Agreement {contract_id}, {company_name} is issuing a formal "
            f"discrepancy notice regarding {ref_id}. Our procurement audit identified billing terms "
            f"that differ from the agreed baseline."
        ),
        "escalation": (
            f"Dear {vendor_name} Billing Director,\n\n"
            f"This is an escalated variance notice from {company_name} concerning {ref_id} under "
            f"Agreement {contract_id}. Due to recurring discrepancies documented in our account history, "
            f"we are pausing approval of the disputed portion pending written resolution and credit issuance."
        ),
    }.get(tactic, f"Dear {vendor_name} Accounts Receivable Team,\n\nWe identified a discrepancy on {ref_id}.")

    lines = []
    for idx, f in enumerate(findings[:6], start=1):
        amt = float(f.get("overcharge_usd") or 0.0)
        amt_txt = f" (est. ${amt:,.2f} USD)" if amt > 0 else ""
        lines.append(f"  {idx}. [{str(f.get('severity', '')).upper()}] {f.get('message')}{amt_txt}")
    findings_block = "\n".join(lines) if lines else f"  1. Discrepancy flagged on {ref_id}."

    ev_block = ", ".join(evidence_refs[:4]) if evidence_refs else "Verified against SHA-256 contract baseline"
    credit_line = (
        f"\nEstimated Disputed Amount: ${total_overcharge_usd:,.2f} USD\n"
        if total_overcharge_usd > 0
        else "\nAction Requested: Confirm alignment with contracted baseline pricing and terms.\n"
    )
    mem_block = f"\nAccount History Note (from Hindsight memory):\n{memory_note}\n" if memory_note else ""

    close = {
        "collaborative": (
            "Please share a revised invoice or credit memo within 5 business days, or reply if you have "
            "a signed amendment we should attach to our file."
        ),
        "firm": (
            "Please issue a credit note or corrected invoice referencing "
            f"{ref_id} within 7 business days, or provide a countersigned amendment authorizing the change."
        ),
        "escalation": (
            "Please reply within 3 business days with a credit note reference and confirmation that future "
            f"invoices will strictly adhere to {contract_id}. We can share the full cryptographic evidence packet upon request."
        ),
    }.get(tactic, "Please issue a corrected invoice or credit note within 7 business days.")

    body = f"""{opening}

Discrepancies Identified:
{findings_block}
{credit_line}
Relevant Contract Clause ({contract_id}):
"{clause_excerpt}"
{mem_block}
Audit Evidence Reference: {ev_block}

{close}

Best regards,
{sender_name}
Accounts Payable & Procurement
{company_name}
"""
    return subject, body.strip()


def generate_dispute_email(
    *,
    vendor_id: str,
    vendor_name: str,
    contract: dict[str, Any] | None,
    ref_id: str,
    findings: list[dict[str, Any]],
    memory: HindsightMemory | None = None,
    tactic: str | None = None,
    sender_name: str = "Dana Whitfield",
    company_name: str = "Halvorsen Foods",
    persist: bool = True,
) -> dict[str, Any]:
    """Generate a memory-aware supplier dispute email and optionally save to reports/disputes.json."""
    mem = memory or HindsightMemory()
    learn = mem.get_vendor_learning_summary(vendor_id)
    recalled = mem.recall(f"{vendor_name} {ref_id} violation credit dispute", vendor_id=vendor_id, limit=4)

    chosen_tactic = (tactic or learn["recommended_tactic"] or "firm").lower()
    if chosen_tactic not in ("collaborative", "firm", "escalation"):
        chosen_tactic = "firm"

    contract_id = (contract or {}).get("contract_id") or (findings[0].get("contract_id") if findings else "N/A")
    clauses = (contract or {}).get("clauses") or []
    clause_excerpt = clauses[0] if clauses else (contract or {}).get("contract_text", "See executed Master Supply Agreement.")
    if len(clause_excerpt) > 360:
        clause_excerpt = clause_excerpt[:357] + "..."

    total_overcharge_usd = round(
        sum(float(f.get("overcharge_usd") or 0.0) for f in findings if f.get("category") != "invoice_above_po_price"),
        2,
    )
    evidence_refs = [
        f"{f.get('evidence_id')} (sha256:{str(f.get('evidence_hash'))[:12]}...)"
        for f in findings
        if f.get("evidence_id")
    ]
    memory_note = learn["recommendation_reason"]
    if learn["violations_remembered"] > 1:
        memory_note += f" Total prior discrepancies remembered for {vendor_name}: {learn['violations_remembered']}."

    # Try Groq LLM first when configured
    llm_model = None
    subject = f"Formal Billing Discrepancy Notice — {contract_id} / {ref_id} ({vendor_name})"
    body = None

    if os.environ.get("GROQ_API_KEY", "").strip():
        system = (
            "You are a senior procurement and accounts payable specialist drafting crisp, factual, "
            "legally careful supplier dispute emails. Never accuse a vendor of fraud; cite exact "
            "contract clauses, dollar figures, and historical account facts. Output JSON with keys "
            "'subject' and 'body'."
        )
        prompt = json.dumps({
            "sender": sender_name,
            "company": company_name,
            "vendor_name": vendor_name,
            "vendor_id": vendor_id,
            "contract_id": contract_id,
            "reference_id": ref_id,
            "tone_tactic": chosen_tactic,
            "estimated_overcharge_usd": total_overcharge_usd,
            "contract_clause": clause_excerpt,
            "findings": [
                {"severity": f.get("severity"), "category": f.get("category"), "message": f.get("message"), "overcharge_usd": f.get("overcharge_usd")}
                for f in findings[:6]
            ],
            "hindsight_memory_context": [r.get("content") for r in recalled["results"]],
            "learning_rationale": memory_note,
            "evidence_refs": evidence_refs[:4],
        }, indent=2)
        llm_raw, llm_model = _call_groq(prompt, system)
        if llm_raw:
            try:
                parsed = json.loads(llm_raw)
                if parsed.get("subject") and parsed.get("body"):
                    subject = str(parsed["subject"])
                    body = str(parsed["body"])
            except json.JSONDecodeError:
                body = llm_raw

    generator_mode = f"groq:{llm_model}" if body and llm_model else "template_grounded"
    if not body:
        subject, body = _template_email(
            vendor_name=vendor_name,
            vendor_id=vendor_id,
            contract_id=contract_id,
            ref_id=ref_id,
            findings=findings,
            total_overcharge_usd=total_overcharge_usd,
            clause_excerpt=clause_excerpt,
            evidence_refs=evidence_refs,
            tactic=chosen_tactic,
            memory_note=memory_note,
            sender_name=sender_name,
            company_name=company_name,
        )

    draft = {
        "dispute_id": f"DSP-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{vendor_id}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "vendor_id": vendor_id,
        "vendor_name": vendor_name,
        "contract_id": contract_id,
        "invoice_id": ref_id,
        "tactic": chosen_tactic,
        "recommended_tactic": learn["recommended_tactic"],
        "recommendation_reason": learn["recommendation_reason"],
        "estimated_overcharge_usd": total_overcharge_usd,
        "subject": subject,
        "body": body,
        "status": "drafted",
        "outcome": None,
        "amount_recovered": 0.0,
        "generator": generator_mode,
        "memory_mode": mem.mode,
        "memories_recalled": len(recalled["results"]),
        "evidence_refs": evidence_refs[:4],
    }

    if persist:
        existing = load_disputes()
        existing.insert(0, draft)
        save_disputes(existing)

    return draft
