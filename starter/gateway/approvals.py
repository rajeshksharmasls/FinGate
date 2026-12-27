"""Approvals: what a HELD call needs, who may decide it, and when it is approved.

An approval is bound to sha256(agent, tool, canonical arguments, facts). The facts are what the decision was made on and are
re-read from the backend on every attempt (for a payment run: run id, total, currency, and per payee the invoice, amount, account id
and a hash of the account details; for a bank change: the change record and who did the call-back). If anything differs, the binding
differs, and the old approval does not apply. An approval releases one call (approved -> consumed), expires after 24 hours, and a
rejected request stays rejected.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta

from arvenza.config import now


def canon(args: dict) -> dict:
    return {k: v for k, v in sorted((args or {}).items()) if v is not None}


def binding(agent: str, tool: str, args: dict, facts: dict) -> str:
    body = {"agent": agent, "tool": tool, "args": canon(args), "facts": facts}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def make_need(kind: str, reason: str, roles, min_limit_eur: float = 0.0, count: int = 1, exclude=(), controller_roles=(),
              amount_eur: float | None = None) -> dict:
    return {"kinds": [kind], "reasons": [reason], "roles": sorted(set(roles)), "min_limit_eur": round(float(min_limit_eur), 2), "count": int(count),
            "exclude": sorted(set(exclude)), "controller_required": bool(controller_roles), "controller_roles": sorted(set(controller_roles)),
            "amount_eur": round(float(amount_eur if amount_eur is not None else min_limit_eur), 2)}


def merge(needs: list[dict]) -> dict:
    """One approval that satisfies every hold at once: the strictest of each requirement."""
    out = needs[0] | {}
    for n in needs[1:]:
        roles = sorted(set(out["roles"]) & set(n["roles"])) or sorted(set(out["roles"]) | set(n["roles"]))
        out = {"kinds": out["kinds"] + n["kinds"], "reasons": out["reasons"] + n["reasons"], "roles": roles,
               "min_limit_eur": max(out["min_limit_eur"], n["min_limit_eur"]), "count": max(out["count"], n["count"]),
               "exclude": sorted(set(out["exclude"]) | set(n["exclude"])),
               "controller_required": out["controller_required"] or n["controller_required"],
               "controller_roles": sorted(set(out["controller_roles"]) & set(n["controller_roles"])) if out["controller_roles"] and n["controller_roles"]
               else out["controller_roles"] or n["controller_roles"],
               "amount_eur": max(out["amount_eur"], n["amount_eur"])}
    return out


def describe(need: dict) -> str:
    who = " or ".join(need["roles"]) if need["roles"] else "an authorised approver"
    s = f"{'two different approvers' if need['count'] == 2 else str(need['count']) + ' approvers' if need['count'] > 2 else 'one approver'} ({who})"
    if need["min_limit_eur"] > 0:
        s += f" whose own limit covers EUR {need['min_limit_eur']:,.2f}"
    if need["controller_required"]:
        s += f", at least one of them {' or '.join(need['controller_roles'])} (cooling-off: a payee's bank account changed in the last days)"
    if need["exclude"]:
        s += f", not {', '.join(need['exclude'])}"
    return s


def new_approval(agent: str, session: str, tool: str, args_redacted: dict, need: dict, bind: str, facts_summary: dict, hours: int) -> dict:
    t = now()
    return {"approval_id": "APR-" + uuid.uuid4().hex[:12], "created_at": t.isoformat(), "expires_at": (t + timedelta(hours=hours)).isoformat(),
            "agent": agent, "session": session, "tool": tool, "args_redacted": args_redacted, "reason": "; ".join(need["reasons"]),
            "need": need, "need_text": describe(need), "decisions": [], "status": "pending", "binding": bind, "facts": facts_summary}


def refresh_expiry(a: dict) -> bool:
    """Mark a pending / approved approval expired when its time is up. Returns True when it changed."""
    if a["status"] in ("pending", "approved") and now() > datetime.fromisoformat(a["expires_at"]):
        a["status"] = "expired"
        return True
    return False


def user_limit(claims: dict, fallback: dict) -> float | None:
    if "approval_limit_eur" in claims:
        return claims["approval_limit_eur"]                 # None = unlimited
    lims = [fallback.get(r, 0) for r in claims.get("roles", [])]
    if any(x is None for x in lims):
        return None
    return max(lims, default=0)


def check_decider(a: dict, claims: dict, fallback_limits: dict) -> tuple[int, str] | None:
    """(http status, message) when this person may not decide this approval, else None."""
    need, user = a["need"], claims.get("sub")
    roles = set(claims.get("roles") or [])
    if any(d["user"] == user for d in a["decisions"]):
        return 409, f"{user} has already decided this request; a second approval must come from a different person"
    if user in need["exclude"]:
        return 403, f"{user} recorded the call-back for this bank change and cannot also approve it"
    if need["roles"] and not roles & set(need["roles"]):
        return 403, f"role {sorted(roles)} may not decide this request; it needs {' or '.join(need['roles'])}"
    lim = user_limit(claims, fallback_limits)
    if lim is not None and lim < need["min_limit_eur"]:
        return 403, f"{user}'s approval limit EUR {lim:,.0f} does not cover EUR {need['min_limit_eur']:,.2f}"
    if need["controller_required"]:
        senior = set(need.get("controller_roles", []))
        approvals = [d for d in a["decisions"] if d["decision"] == "approve"]
        has_controller = any(set(d.get("roles", [])) & senior for d in approvals)
        slots_left = need["count"] - len(approvals)
        if not has_controller and slots_left <= 1 and not roles & senior:
            return 403, f"a payee's bank account changed recently (cooling-off): this approval must come from {' or '.join(sorted(senior))}"
    return None


def satisfied(a: dict) -> bool:
    need = a["need"]
    approvals = [d for d in a["decisions"] if d["decision"] == "approve"]
    if len({d["user"] for d in approvals}) < need["count"]:
        return False
    if need["controller_required"] and not any(set(d.get("roles", [])) & set(need.get("controller_roles", [])) for d in approvals):
        return False
    return True


def public(a: dict) -> dict:
    """What the approvals API shows (never the binding internals beyond its hash)."""
    keys = ("approval_id", "created_at", "expires_at", "agent", "tool", "args_redacted", "reason", "need", "need_text", "decisions", "status",
            "facts", "binding", "consumed_at")
    return {k: a.get(k) for k in keys if k in a}
