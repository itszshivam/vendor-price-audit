"""Persistent JSON state store for Month Plan, Notifications, and Trend Scans."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


# ---------------- Scan History ----------------

def get_scan_state(output_dir: Path) -> dict[str, Any]:
    path = output_dir / "scan_state.json"
    return _read_json(path, {
        "last_scan_at": None,
        "last_scan_duration_ms": 0,
        "scan_count": 0,
        "last_findings": 0,
        "last_drifts": 0,
        "last_fair_changes": 0,
        "last_trigger": "initial",
        "nightly_enabled": False,
    })


def record_scan_state(
    output_dir: Path,
    *,
    duration_ms: int,
    findings_count: int,
    drifts_count: int,
    fair_changes_count: int,
    trigger: str = "manual",
    nightly_enabled: bool | None = None,
) -> dict[str, Any]:
    state = get_scan_state(output_dir)
    state.update({
        "last_scan_at": _now_iso(),
        "last_scan_duration_ms": int(duration_ms),
        "scan_count": int(state.get("scan_count", 0)) + 1,
        "last_findings": int(findings_count),
        "last_drifts": int(drifts_count),
        "last_fair_changes": int(fair_changes_count),
        "last_trigger": trigger,
    })
    if nightly_enabled is not None:
        state["nightly_enabled"] = bool(nightly_enabled)
    _write_json(output_dir / "scan_state.json", state)
    return state


# ---------------- Notifications ----------------

def get_notification_state(output_dir: Path) -> dict[str, Any]:
    return _read_json(output_dir / "notifications_state.json", {
        "read_ids": [],
        "dismissed_ids": [],
        "high_only": False,
        "updated_at": None,
    })


def update_notification_state(
    output_dir: Path,
    *,
    action: str,
    notif_id: str | None = None,
    notif_ids: list[str] | None = None,
    high_only: bool | None = None,
) -> dict[str, Any]:
    state = get_notification_state(output_dir)
    read_set = set(state.get("read_ids") or [])
    dismiss_set = set(state.get("dismissed_ids") or [])

    if action == "mark_read" and notif_id:
        read_set.add(notif_id)
    elif action == "mark_all_read":
        for nid in (notif_ids or []):
            read_set.add(nid)
    elif action == "dismiss" and notif_id:
        dismiss_set.add(notif_id)
        read_set.add(notif_id)
    elif action == "clear_read":
        dismiss_set.update(read_set)
    elif action == "reset":
        read_set.clear()
        dismiss_set.clear()
    elif action == "set_high_only" and high_only is not None:
        state["high_only"] = bool(high_only)

    state["read_ids"] = sorted(read_set)
    state["dismissed_ids"] = sorted(dismiss_set)
    state["updated_at"] = _now_iso()
    _write_json(output_dir / "notifications_state.json", state)
    return state


# ---------------- Month Plan ----------------

def load_month_plan_state(output_dir: Path, default_plan: dict[str, Any]) -> dict[str, Any]:
    path = output_dir / "month_plan_state.json"
    saved = _read_json(path, None)
    if isinstance(saved, dict) and isinstance(saved.get("weeks"), list) and saved["weeks"]:
        return saved
    seeded = {
        **default_plan,
        "updated_at": _now_iso(),
    }
    _write_json(path, seeded)
    return seeded


def update_month_plan_goal(output_dir: Path, default_plan: dict[str, Any], goal_usd: float) -> dict[str, Any]:
    plan = load_month_plan_state(output_dir, default_plan)
    plan["goal_usd"] = round(max(100.0, float(goal_usd)), 2)
    plan["updated_at"] = _now_iso()
    _write_json(output_dir / "month_plan_state.json", plan)
    return plan


def add_month_plan_session(
    output_dir: Path,
    default_plan: dict[str, Any],
    *,
    week_index: int,
    day: str,
    task: str,
    state: str = "planned",
) -> dict[str, Any]:
    plan = load_month_plan_state(output_dir, default_plan)
    idx = max(0, min(len(plan["weeks"]) - 1, int(week_index)))
    plan["weeks"][idx]["sessions"].append({
        "session_id": f"SES-{uuid.uuid4().hex[:8].upper()}",
        "day": day.strip() or "Thu",
        "task": task.strip(),
        "state": state if state in ("done", "today", "planned", "skipped") else "planned",
    })
    plan["weeks"][idx]["completed"] = all(s["state"] in ("done", "skipped") for s in plan["weeks"][idx]["sessions"])
    plan["updated_at"] = _now_iso()
    _write_json(output_dir / "month_plan_state.json", plan)
    return plan


def update_month_plan_session(
    output_dir: Path,
    default_plan: dict[str, Any],
    *,
    session_id: str,
    new_state: str | None = None,
    move_to_week: int | None = None,
    delete: bool = False,
) -> dict[str, Any]:
    plan = load_month_plan_state(output_dir, default_plan)
    found = None
    src_idx = None
    for wi, week in enumerate(plan["weeks"]):
        for si, sess in enumerate(week["sessions"]):
            if sess.get("session_id") == session_id:
                found = sess
                src_idx = wi
                if delete or move_to_week is not None:
                    week["sessions"].pop(si)
                break
        if found is not None:
            break

    if found is not None and not delete:
        if new_state in ("done", "today", "planned", "skipped"):
            found["state"] = new_state
        if move_to_week is not None:
            dst_idx = max(0, min(len(plan["weeks"]) - 1, int(move_to_week)))
            plan["weeks"][dst_idx]["sessions"].append(found)
        elif src_idx is not None:
            pass

    for week in plan["weeks"]:
        week["completed"] = bool(week["sessions"]) and all(s["state"] in ("done", "skipped") for s in week["sessions"])

    plan["updated_at"] = _now_iso()
    _write_json(output_dir / "month_plan_state.json", plan)
    return plan
