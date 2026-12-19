"""Hindsight persistent agent memory integration with transparent local fallback.

Supports:
- Hindsight Cloud (https://api.hindsight.vectorize.io) via official REST API
- Self-hosted Hindsight OSS (e.g., http://localhost:8888)
- Persistent local JSON memory store (reports/hindsight_local_bank.json) when no
  live Hindsight endpoint/key is configured, so the pipeline and dashboard remain
  runnable offline during development and testing.

Official Hindsight REST endpoints used:
- POST /v1/default/banks/{bank_id}/memories/retain
- POST /v1/default/banks/{bank_id}/memories/recall
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_LOCAL_BANK = PROJECT_ROOT / "reports" / "hindsight_local_bank.json"
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")


def load_dotenv(env_path: Path | None = None) -> None:
    """Minimal stdlib .env loader (does not overwrite existing env vars)."""
    path = env_path or (PROJECT_ROOT / ".env")
    if not path.is_file():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


load_dotenv()


def _tokenize(text: str) -> set[str]:
    return {t for t in TOKEN_RE.findall((text or "").lower()) if len(t) > 1}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _memory_id(content: str, vendor_id: str | None = None, category: str = "general") -> str:
    payload = f"{vendor_id or ''}|{category}|{content}".encode("utf-8")
    return "MEM-" + hashlib.sha256(payload).hexdigest()[:12].upper()


class HindsightMemory:
    """Unified interface for retain, recall, and vendor learning over time."""

    def __init__(
        self,
        api_url: str | None = None,
        api_key: str | None = None,
        bank_id: str | None = None,
        local_bank_path: Path | str | None = None,
        timeout: float = 8.0,
    ) -> None:
        self.api_url = (api_url or os.environ.get("HINDSIGHT_API_URL") or "").rstrip("/")
        self.api_key = (api_key if api_key is not None else os.environ.get("HINDSIGHT_API_KEY", "")).strip()
        self.bank_id = (bank_id or os.environ.get("HINDSIGHT_BANK_ID") or "vendor-price-audit-v1").strip()
        self.local_bank_path = Path(local_bank_path or DEFAULT_LOCAL_BANK)
        self.timeout = timeout
        self.last_remote_error: str | None = None

        self._use_remote = bool(self.api_url and (self.api_key or "localhost" in self.api_url or "127.0.0.1" in self.api_url))
        if self._use_remote and "hindsight.vectorize.io" in self.api_url and not self.api_key:
            self._use_remote = False

    @property
    def mode(self) -> str:
        if self._use_remote:
            if "hindsight.vectorize.io" in self.api_url:
                return "hindsight_cloud"
            return "hindsight_oss"
        return "local_fallback"

    @property
    def mode_label(self) -> str:
        return {
            "hindsight_cloud": "Hindsight Cloud (live)",
            "hindsight_oss": "Hindsight OSS (live)",
            "local_fallback": "Local memory store (offline)",
        }.get(self.mode, self.mode)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _post_json(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=self._headers(), method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def _load_local(self) -> dict[str, Any]:
        if not self.local_bank_path.is_file():
            return {
                "bank_id": self.bank_id,
                "created_at": _now_iso(),
                "updated_at": _now_iso(),
                "memories": [],
            }
        try:
            data = json.loads(self.local_bank_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("memories"), list):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"bank_id": self.bank_id, "created_at": _now_iso(), "updated_at": _now_iso(), "memories": []}

    def _save_local(self, store: dict[str, Any]) -> None:
        store["updated_at"] = _now_iso()
        self.local_bank_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.local_bank_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(store, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.local_bank_path)

    def _append_local(self, memory: dict[str, Any]) -> bool:
        store = self._load_local()
        if any(m.get("id") == memory["id"] for m in store["memories"]):
            return False
        store["memories"].append(memory)
        self._save_local(store)
        return True

    def retain(
        self,
        content: str,
        *,
        vendor_id: str | None = None,
        category: str = "general",
        event_date: str | None = None,
        metadata: dict[str, Any] | None = None,
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        """Store a memory entry locally and (when configured) in Hindsight Cloud/OSS."""
        mem_id = _memory_id(content, vendor_id, category)
        record = {
            "id": mem_id,
            "bank_id": self.bank_id,
            "vendor_id": vendor_id,
            "category": category,
            "event_date": event_date or _now_iso()[:10],
            "created_at": _now_iso(),
            "content": content.strip(),
            "metadata": metadata or {},
            "synced_remote": False,
        }

        if self._use_remote and sync_remote:
            try:
                endpoint = f"/v1/default/banks/{self.bank_id}/memories/retain"
                self._post_json(
                    endpoint,
                    {
                        "content": record["content"],
                        "context": f"vendor_id={vendor_id or 'global'}; category={category}; date={record['event_date']}",
                        "metadata": {
                            "vendor_id": vendor_id or "",
                            "category": category,
                            "event_date": record["event_date"],
                            **(metadata or {}),
                        },
                    },
                )
                record["synced_remote"] = True
                self.last_remote_error = None
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                self.last_remote_error = str(exc)

        inserted = self._append_local(record)
        return {"inserted": inserted, "memory": record, "mode": self.mode}

    def recall(
        self,
        query: str,
        *,
        vendor_id: str | None = None,
        category: str | None = None,
        limit: int = 8,
    ) -> dict[str, Any]:
        """Recall relevant memories using Hindsight TEMPR search when live, else local scoring."""
        results: list[dict[str, Any]] = []
        source_mode = "local_fallback"

        if self._use_remote:
            try:
                endpoint = f"/v1/default/banks/{self.bank_id}/memories/recall"
                scoped_query = f"{vendor_id} {query}".strip() if vendor_id else query
                resp = self._post_json(endpoint, {"query": scoped_query})
                raw_items = resp.get("results") or resp.get("memories") or []
                for idx, item in enumerate(raw_items[:limit]):
                    if isinstance(item, str):
                        text = item
                        m_type = "experience"
                    else:
                        text = item.get("text") or item.get("content") or ""
                        m_type = item.get("type") or item.get("category") or "experience"
                    if text:
                        results.append({
                            "id": (item.get("id") if isinstance(item, dict) else None) or f"HS-{idx + 1}",
                            "content": text,
                            "category": m_type,
                            "vendor_id": vendor_id,
                            "score": round(max(0.1, 1.0 - idx * 0.08), 3),
                            "source": self.mode,
                        })
                if results:
                    source_mode = self.mode
                    self.last_remote_error = None
                    return {"query": query, "mode": source_mode, "results": results}
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                self.last_remote_error = str(exc)

        store = self._load_local()
        q_tokens = _tokenize(query)
        scored: list[tuple[float, dict[str, Any]]] = []
        for mem in store["memories"]:
            if vendor_id and mem.get("vendor_id") != vendor_id:
                continue
            if category and mem.get("category") != category:
                continue
            text = f"{mem.get('content', '')} {mem.get('category', '')} {mem.get('vendor_id', '')}"
            m_tokens = _tokenize(text)
            overlap = len(q_tokens & m_tokens)
            # Prioritize dispute outcomes, cumulative drift, and active contract rules
            cat_boost = {
                "dispute_outcome": 1.6,
                "vendor_reply": 1.5,
                "contract_terms": 1.3,
                "amendment_proposal": 1.3,
                "cumulative_drift": 1.25,
                "violation": 1.15,
                "invoice_snapshot": 0.9,
            }.get(mem.get("category", ""), 1.0)
            score = (overlap + (0.4 if not q_tokens else 0.0)) * cat_boost
            if q_tokens and overlap == 0 and not vendor_id:
                continue
            recency_bonus = 0.05 if str(mem.get("event_date", "")) >= "2025-01-01" else 0.0
            scored.append((score + recency_bonus, mem))

        scored.sort(key=lambda pair: (pair[0], pair[1].get("event_date", "")), reverse=True)
        for score, mem in scored[:limit]:
            results.append({
                "id": mem.get("id"),
                "content": mem.get("content"),
                "category": mem.get("category"),
                "vendor_id": mem.get("vendor_id"),
                "event_date": mem.get("event_date"),
                "metadata": mem.get("metadata", {}),
                "score": round(score, 3),
                "source": "local_fallback",
            })

        return {"query": query, "mode": source_mode, "results": results}

    def status(self) -> dict[str, Any]:
        store = self._load_local()
        by_category: dict[str, int] = {}
        vendors: set[str] = set()
        remote_synced = 0
        for mem in store["memories"]:
            cat = mem.get("category", "general")
            by_category[cat] = by_category.get(cat, 0) + 1
            if mem.get("vendor_id"):
                vendors.add(mem["vendor_id"])
            if mem.get("synced_remote"):
                remote_synced += 1
        return {
            "mode": self.mode,
            "mode_label": self.mode_label,
            "api_url": self.api_url or None,
            "bank_id": self.bank_id,
            "configured_remote": self._use_remote,
            "remote_synced_count": remote_synced,
            "total_memories": len(store["memories"]),
            "vendors_tracked": len(vendors),
            "by_category": by_category,
            "updated_at": store.get("updated_at"),
            "last_remote_error": self.last_remote_error,
        }

    def list_vendor_memories(self, vendor_id: str, limit: int = 50) -> list[dict[str, Any]]:
        store = self._load_local()
        items = [m for m in store["memories"] if m.get("vendor_id") == vendor_id]
        items.sort(key=lambda m: (m.get("event_date", ""), m.get("created_at", "")), reverse=True)
        return items[:limit]

    def get_vendor_learning_summary(self, vendor_id: str) -> dict[str, Any]:
        """Summarize what the agent has learned about a vendor from past interactions."""
        mems = self.list_vendor_memories(vendor_id, limit=200)
        outcomes = [m for m in mems if m.get("category") in ("dispute_outcome", "vendor_reply")]
        tactic_wins: dict[str, dict[str, float]] = {}
        total_recovered = 0.0
        for o in outcomes:
            meta = o.get("metadata") or {}
            tactic = meta.get("tactic", "firm")
            status = str(meta.get("outcome", "")).lower()
            recovered = float(meta.get("amount_recovered") or 0.0)
            total_recovered += recovered
            bucket = tactic_wins.setdefault(tactic, {"attempts": 0, "wins": 0, "recovered": 0.0})
            bucket["attempts"] += 1
            bucket["recovered"] += recovered
            if status in ("credited", "resolved", "accepted", "partial_credit"):
                bucket["wins"] += 1

        recommended_tactic = "firm"
        rationale = "Default formal citation tone (no closed dispute outcomes recorded yet for this vendor)."
        if tactic_wins:
            ranked = sorted(
                tactic_wins.items(),
                key=lambda kv: (kv[1]["wins"] / max(1, kv[1]["attempts"]), kv[1]["recovered"]),
                reverse=True,
            )
            best_tactic, stats = ranked[0]
            if stats["wins"] > 0:
                recommended_tactic = best_tactic
                rate = round((stats["wins"] / stats["attempts"]) * 100)
                rationale = (
                    f"Hindsight memory recalls {int(stats['wins'])}/{int(stats['attempts'])} successful "
                    f"'{best_tactic}' disputes with this vendor ({rate}% concession rate, "
                    f"${stats['recovered']:,.2f} credited)."
                )

        return {
            "vendor_id": vendor_id,
            "total_memories": len(mems),
            "violations_remembered": sum(1 for m in mems if m.get("category") == "violation"),
            "drifts_remembered": sum(1 for m in mems if m.get("category") == "cumulative_drift"),
            "amendments_remembered": sum(1 for m in mems if m.get("category") == "amendment_proposal"),
            "outcomes_recorded": len(outcomes),
            "total_recovered_recorded": round(total_recovered, 2),
            "tactic_stats": tactic_wins,
            "recommended_tactic": recommended_tactic,
            "recommendation_reason": rationale,
        }

    def record_dispute_outcome(
        self,
        *,
        vendor_id: str,
        vendor_name: str,
        invoice_id: str,
        tactic: str,
        outcome: str,
        amount_recovered: float = 0.0,
        notes: str = "",
        contact_name: str = "",
    ) -> dict[str, Any]:
        """Feed vendor replies and credit outcomes back into Hindsight to close the learning loop."""
        content = (
            f"Dispute outcome for {vendor_name} ({vendor_id}) on invoice {invoice_id}: "
            f"tactic='{tactic}', outcome='{outcome}', amount_recovered=${amount_recovered:,.2f}"
            + (f", contact='{contact_name}'" if contact_name else "")
            + (f". Notes: {notes}" if notes else ".")
        )
        return self.retain(
            content,
            vendor_id=vendor_id,
            category="dispute_outcome",
            event_date=_now_iso()[:10],
            metadata={
                "invoice_id": invoice_id,
                "tactic": tactic,
                "outcome": outcome,
                "amount_recovered": round(float(amount_recovered), 2),
                "contact_name": contact_name,
                "notes": notes,
            },
        )

    def sync_operational_data(
        self,
        contracts: list[dict[str, Any]],
        invoices: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        amendments: list[dict[str, Any]] | None = None,
        *,
        seed_remote: bool = False,
    ) -> dict[str, Any]:
        """Idempotently ingest contracts, amendments, drift/violation highlights, and invoice snapshots."""
        store = self._load_local()
        existing_ids = {m.get("id") for m in store["memories"]}
        added = 0
        remote_pushed = 0

        def _stage(content: str, vendor_id: str | None, category: str, event_date: str, metadata: dict[str, Any]) -> None:
            nonlocal added, remote_pushed
            mid = _memory_id(content, vendor_id, category)
            if mid in existing_ids:
                return
            rec = {
                "id": mid,
                "bank_id": self.bank_id,
                "vendor_id": vendor_id,
                "category": category,
                "event_date": event_date,
                "created_at": _now_iso(),
                "content": content,
                "metadata": metadata,
                "synced_remote": False,
            }
            if seed_remote and self._use_remote and remote_pushed < 40:
                try:
                    self._post_json(
                        f"/v1/default/banks/{self.bank_id}/memories/retain",
                        {"content": content, "metadata": {"vendor_id": vendor_id or "", "category": category}},
                    )
                    rec["synced_remote"] = True
                    remote_pushed += 1
                except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
                    pass
            store["memories"].append(rec)
            existing_ids.add(mid)
            added += 1

        # 1. Retain every contract baseline & price lock
        for c in contracts:
            v = c.get("vendor") or {}
            vid = v.get("vendor_id")
            vname = v.get("name", vid)
            lock = c.get("price_lock") or {}
            lock_str = (
                f"Price lock active {lock.get('start_date')} to {lock.get('end_date')}."
                if lock.get("enabled")
                else "No active price lock."
            )
            skus = ", ".join(
                f"{li.get('sku')}={c.get('currency')} {li.get('unit_price')}/{li.get('unit')}"
                for li in (c.get("line_items") or [])[:6]
            )
            fees = ", ".join(c.get("permitted_fee_types") or []) or "none"
            content = (
                f"Contract {c.get('contract_id')} with {vname} ({vid}): effective "
                f"{c.get('effective_date')} to {c.get('end_date')}, currency {c.get('currency')}, "
                f"Net {c.get('payment_terms_days')} days, incoterm {c.get('incoterm')}, "
                f"permitted fees [{fees}], max freight {c.get('max_freight_pct_of_subtotal')}%. "
                f"{lock_str} Post-lock max increase {c.get('post_lock_max_annual_increase_pct', 0)}% "
                f"(index: {c.get('post_lock_escalation_index') or 'none'}). Baseline SKUs: {skus}."
            )
            _stage(content, vid, "contract_terms", str(c.get("effective_date") or "2024-01-01"), {
                "contract_id": c.get("contract_id"),
                "price_lock_end": lock.get("end_date"),
                "currency": c.get("currency"),
            })

        # 2. Retain incoming amendment proposals
        for a in amendments or []:
            vid = a.get("vendor_id")
            vname = a.get("vendor_name", vid)
            changes = a.get("changes") or {}
            items = ", ".join(
                f"{li.get('sku')} +{li.get('change_pct')}%"
                for li in (changes.get("line_items") or [])
            )
            content = (
                f"Proposed amendment {a.get('amendment_id')} from {vname} ({vid}) on contract "
                f"{a.get('base_contract_id')}, status {a.get('document_status')}. "
                f"Received {a.get('received_date')}, proposed effective {a.get('proposed_effective_date')}. "
                f"Changes: {items or changes.get('type')}."
            )
            _stage(content, vid, "amendment_proposal", str(a.get("received_date") or "2025-05-20"), {
                "amendment_id": a.get("amendment_id"),
                "contract_id": a.get("base_contract_id"),
                "status": a.get("document_status"),
            })

        # 3. Retain invoice date lookup + high-signal violations & cumulative drift
        inv_dates = {i.get("invoice_id"): i.get("invoice_date", "") for i in invoices}
        v_names = {(c.get("vendor") or {}).get("vendor_id"): (c.get("vendor") or {}).get("name", "") for c in contracts}

        for f in findings:
            sev = str(f.get("severity", "")).lower()
            cat = f.get("category", "")
            if sev not in ("high", "medium", "review"):
                continue
            vid = f.get("vendor_id")
            if cat == "invoice_above_po_price":
                # Skip duplicate PO mirror entries to keep memory dense and high-signal
                continue
            mem_cat = "cumulative_drift" if cat == "cumulative_price_drift" else (
                "amendment_proposal" if f.get("amendment_id") else "violation"
            )
            ev_date = inv_dates.get(f.get("invoice_id"), "") or "2025-05-20"
            prefix = f"{v_names.get(vid, vid)} ({vid}) "
            ref = f.get("invoice_id") or f.get("amendment_id") or f.get("contract_id")
            content = f"{prefix}[{sev.upper()} / {cat}] on {ref} ({f.get('contract_id')}): {f.get('message')}"
            _stage(content, vid, mem_cat, ev_date, {
                "invoice_id": f.get("invoice_id"),
                "contract_id": f.get("contract_id"),
                "category": cat,
                "severity": sev,
                "sku": f.get("sku"),
            })

        # 4. Seed realistic baseline historical dispute outcomes for demonstration
        #    ONLY on first-time initialization so the learning loop has clear examples,
        #    clearly tagged as historical baseline outcomes in metadata.
        has_any_outcome = any(m.get("category") == "dispute_outcome" for m in store["memories"])
        if not has_any_outcome:
            seed_outcomes = [
                (
                    "V001", "Meridian Packaging Co.", "V001-INV-00001", "firm", "credited", 412.50,
                    "Citing exact clause date range and prior invoice baseline produced a credit note within 4 business days.",
                    "R. Okafor", "2024-11-14",
                ),
                (
                    "V014", "V014 Chemical Supply", "V014-INV-00003", "collaborative", "credited", 620.00,
                    "Attaching the side-by-side unit conversion sheet worked faster than escalating.",
                    "Accounts Desk", "2025-01-22",
                ),
                (
                    "V032", "V032 Industrial Metals", "V032-INV-00002", "escalation", "partial_credit", 880.40,
                    "Firm email stalled; escalating with SHA-256 evidence packet led to immediate partial credit.",
                    "Billing Director", "2025-02-10",
                ),
            ]
            for vid, vname, inv_id, tactic, outcome, amt, notes, contact, dt in seed_outcomes:
                if vid in v_names:
                    vname = v_names[vid]
                    content = (
                        f"Dispute outcome for {vname} ({vid}) on invoice {inv_id}: "
                        f"tactic='{tactic}', outcome='{outcome}', amount_recovered=${amt:,.2f}, "
                        f"contact='{contact}'. Notes: {notes}"
                    )
                    _stage(content, vid, "dispute_outcome", dt, {
                        "invoice_id": inv_id,
                        "tactic": tactic,
                        "outcome": outcome,
                        "amount_recovered": amt,
                        "contact_name": contact,
                        "notes": notes,
                        "seeded_baseline": True,
                    })

        if added > 0 or not self.local_bank_path.exists():
            self._save_local(store)

        return {
            "added": added,
            "total_memories": len(store["memories"]),
            "remote_pushed": remote_pushed,
            "mode": self.mode,
            "mode_label": self.mode_label,
        }

    def compare_with_without_memory(
        self,
        vendor_id: str,
        *,
        vendor_name: str,
        contract: dict[str, Any] | None,
        latest_finding: dict[str, Any] | None,
        vendor_invoice_count: int = 0,
        vendor_overcharge_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Produce a grounded side-by-side comparison for demos and articles."""
        recalled = self.recall(
            f"{vendor_name} price lock violation drift dispute credit",
            vendor_id=vendor_id,
            limit=5,
        )
        learn = self.get_vendor_learning_summary(vendor_id)

        without_points = [
            "Reads only the single incoming invoice PDF/JSON in isolation.",
            "Cannot tell whether a 1–5% price move is new, cumulative creep, or contract-permitted.",
            "Does not remember past violations, prior credit notes, or pending amendments.",
            "Drafts a generic template email with no evidence of prior dispute history.",
        ]
        if latest_finding:
            without_msg = (
                f"\"Invoice {latest_finding.get('invoice_id') or latest_finding.get('amendment_id')} "
                f"from {vendor_name} shows a standard charge. Without historical contract or invoice "
                f"memory, I cannot verify if a price lock applies or if this vendor has raised prices before.\""
            )
        else:
            without_msg = f"\"Invoice from {vendor_name} looks formatted properly. No anomalies detected.\""

        lock = (contract or {}).get("price_lock") or {}
        lock_clause = (
            f"Contract {contract.get('contract_id')} locks prices through {lock.get('end_date')}."
            if contract and lock.get("enabled")
            else f"Contract {(contract or {}).get('contract_id', 'on file')} terms recalled."
        )
        with_msg = (
            f"\"FLAGGED: {vendor_name} ({vendor_id}) — {lock_clause} "
            f"Hindsight recalled {learn['total_memories']} memories ({learn['violations_remembered']} prior violations, "
            f"{learn['drifts_remembered']} cumulative drift events, {vendor_invoice_count} historical invoices) "
            f"totaling ${vendor_overcharge_usd:,.2f} in detected exposure. "
            f"Recommended dispute tactic: '{learn['recommended_tactic']}' — {learn['recommendation_reason']}\""
        )

        return {
            "vendor_id": vendor_id,
            "vendor_name": vendor_name,
            "memory_mode": self.mode,
            "memory_mode_label": self.mode_label,
            "without_memory": {
                "label": "Stateless agent (no memory)",
                "summary": without_msg,
                "points": without_points,
                "risk_detected": False,
                "context_items_used": 1,
            },
            "with_memory": {
                "label": f"Watchdog with {self.mode_label}",
                "summary": with_msg,
                "recommended_tactic": learn["recommended_tactic"],
                "recommendation_reason": learn["recommendation_reason"],
                "recalled_memories": recalled["results"],
                "risk_detected": bool(latest_finding or learn["violations_remembered"] > 0),
                "context_items_used": learn["total_memories"],
            },
        }
