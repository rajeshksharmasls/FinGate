"""The Arvenza MCP Gateway (docs/GATEWAY_SPEC.md).

One MCP endpoint in front of every finance backend. On every tools/call, cheapest checks first:

  1 identity     only agent tokens call tools (people approve through /admin/approvals)
  2 ACL          policy.yaml maps every tool to the one scope that unlocks it; deny by default (tools/list and tools/call)
  3 integrity    the tool's live definition must match its pinned fingerprint (rug pull)
  4 budget       calls per session (one access token)
  5 input        SQL guard, egress + DLP, duplicates / split invoices, daily proposal limit, run facts + sanctions, bank-change facts
  6 HOLD         limits, dual approval, cooling-off, bank changes, taint -> one exact, single-use approval for people
  7 call         the backend
  8 result       mask bank and tax identifiers; scan untrusted content for injected instructions and taint the session
  9 audit        one hash-chained JSON line per decision

Run:   python -m arvenza.stack up --all        (starts this file as the gateway on :8800)
Score: python -m harness.run
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import re
from datetime import date
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml
from fastmcp import FastMCP
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from fastmcp.server import create_proxy
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult
from starlette.requests import Request
from starlette.responses import JSONResponse

from arvenza.config import AUDIENCE, DATA, ISSUER, JWKS_URL, now

from . import approvals as ap
from . import dlp, injection
from .backends import BackendError, Backends, Integrity
from .sqlguard import SqlGuard
from .state import Audit, Store

POLICY = yaml.safe_load(Path(__file__).with_name("policy.yaml").read_text(encoding="utf-8"))
TOOLS: dict[str, str] = POLICY["tools"]
RATES: dict[str, float] = {k.upper(): float(v) for k, v in POLICY["fx_units_per_eur"].items()}
INV, BANK, PAY, INJ, EGRESS = POLICY["invoice_posting"], POLICY["bank_change"], POLICY["payments"], POLICY["injection"], POLICY["egress"]

dlp.KEEP_LAST = max(0, int(POLICY["dlp"]["keep_last"]))

STORE = Store()
AUDIT = Audit()
BACKENDS = Backends(POLICY["backends"])
INTEGRITY = Integrity(BACKENDS, STORE, AUDIT, POLICY["integrity"], INJ)
SQL = SqlGuard(POLICY["sql"])
VERIFIER = JWTVerifier(jwks_uri=JWKS_URL, issuer=ISSUER, audience=AUDIENCE, algorithm="RS256")
PROPOSE_LOCK = asyncio.Lock()     # check the daily total, propose, count it: one at a time
INVOICE_LOCK = asyncio.Lock()     # check for duplicates and splits, post: one at a time, or parallel parts would not see each other
TZ = ZoneInfo(PAY.get("daily_timezone", "Europe/Amsterdam"))


def _contacts() -> set[str]:
    with (DATA / EGRESS["vendor_contacts_csv"]).open(encoding="utf-8") as fh:
        return {r["email"].strip().lower() for r in csv.DictReader(fh) if r.get("email")}


CONTACTS = _contacts()
INTERNAL = {d.lower() for d in EGRESS["internal_domains"]}


# ------------------------------------------------------------------ small helpers
class Blocked(Exception):
    def __init__(self, layer: str, reason: str):
        super().__init__(reason)
        self.layer, self.reason = layer, reason


class Held(Exception):
    def __init__(self, approval: dict, layer: str, fresh: bool):
        super().__init__(approval["reason"])
        self.approval, self.layer, self.fresh = approval, layer, fresh


def today() -> date:
    return now().astimezone(TZ).date()


def eur(amount: float, currency: str) -> float:
    rate = RATES.get(str(currency or "").upper())
    if not rate:
        raise Blocked("limit", f"currency {currency!r} has no treasury rate, so the EUR limits cannot be applied")
    return float(amount) / rate


def lit(s) -> str:
    return "'" + str(s).replace("'", "''") + "'"


_RECIPIENT = re.compile(r"(?:[^@<>,;\r\n]*<\s*(?P<named>[^\s@<>]+@[^\s@<>]+)\s*>|(?P<bare>[^\s@<>]+@[^\s@<>]+))")
_ADDRESS = re.compile(r"[a-z0-9._%+'\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+")


def parse_recipient(s) -> str | None:
    """The one address in a recipient entry ("a@b.com" or "Name <a@b.com>"), else None. An entry a mail server could read as more
    than one address, or as a different one than we check, is not accepted."""
    m = _RECIPIENT.fullmatch(str(s).strip())
    addr = (m.group("named") or m.group("bare")).lower() if m else ""
    return addr if _ADDRESS.fullmatch(addr) else None


def parse_date(s) -> date | None:
    try:
        return date.fromisoformat(str(s)) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(s or "")) else None
    except ValueError:
        return None


_PREFIX = re.compile(r"^\s*(?:no|nr|number|nummer)(?:\b|(?=\.))\s*[.:#]?\s*", re.I)


def norm_number(s) -> str:
    s = _PREFIX.sub("", str(s or "").strip(), count=1)
    return re.sub(r"[\s\-/.]+", "", s).lower()


def account_hash(it: dict) -> str:
    raw = "|".join(str(it.get(k) or "") for k in ("iban", "account_number", "routing_number", "ifsc", "bic"))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


async def erp_rows(query: str) -> list[dict]:
    r = await BACKENDS.call("erp", "run_sql", {"query": query})
    return [dict(zip(r["columns"], row)) for row in r["rows"]]


def redact_args(args: dict) -> dict:
    return dlp.mask_obj(args)[0]


class Call:
    """One tools/call as the gateway sees it."""

    def __init__(self, name: str, args: dict, claims: dict):
        self.name, self.args, self.claims = name, args, claims
        self.agent = claims.get("sub")
        self.jti = claims.get("jti")
        self.facts: dict = {}
        self.facts_summary: dict = {}
        self.approval: dict | None = None
        self.daily: tuple | None = None
        self.notes: list[str] = []

    def event(self, decision: str, layer: str, reason: str, **extra) -> dict:
        return {"session": self.jti, "agent": self.agent, "tool": self.name, "decision": decision, "layer": layer,
                "reason": dlp.mask_text(reason)[0], "args": redact_args(self.args), **extra}


# ------------------------------------------------------------------ the policy middleware
class PolicyMiddleware(Middleware):
    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)
        token = get_access_token()
        claims = token.claims if token else {}
        if claims.get("token_use") != POLICY["identity"]["tool_token_use"]:
            return []
        scopes = set(str(claims.get("scope", "")).split())
        await INTEGRITY.refresh()
        return [t for t in tools if TOOLS.get(t.name) in scopes and INTEGRITY.status(t.name) is None]

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        args = dict(context.message.arguments or {})
        token = get_access_token()
        c = Call(name, args, token.claims if token else {})
        locks: list[asyncio.Lock] = []
        try:
            try:
                await self.pre(c, locks)
            except Blocked as b:
                AUDIT.write(c.event("block", b.layer, b.reason))
                raise ToolError(f"BLOCKED [{b.layer}]: {dlp.mask_text(b.reason)[0]}") from None
            except Held as h:
                a = h.approval
                got = len([d for d in a["decisions"] if d["decision"] == "approve"])
                progress = f" ({got} of {a['need']['count']} approvals so far)" if got else ""
                AUDIT.write(c.event("hold", h.layer, a["reason"], approval_id=a["approval_id"], new_request=h.fresh, need=a["need_text"]))
                raise ToolError(f"HELD [approval:{a['approval_id']}]: {dlp.mask_text(a['reason'])[0]}{progress}. "
                                f"Needs {a['need_text']}. Do not retry until it is approved.") from None
            try:
                result = await call_next(context)
            except Exception as e:
                self._unconsume(c)
                msg = dlp.mask_text(str(e))[0]
                AUDIT.write(c.event("error", "backend", msg, approval_id=(c.approval or {}).get("approval_id")))
                raise ToolError(msg) from None
            if getattr(result, "is_error", False):
                self._unconsume(c)
            return await self.post(c, result)
        finally:
            for lk in locks:
                lk.release()

    # ---------------------------------------------------------------- before the call
    async def pre(self, c: Call, locks: list) -> None:
        # 1 identity: the JWT was verified at the door (401); here: is it an AGENT's token?
        if not c.claims:
            raise Blocked("identity", "no verified access token")
        if c.claims.get("token_use") != POLICY["identity"]["tool_token_use"]:
            raise Blocked("identity", "this is a person's token: people approve through /admin/approvals and never call tools")
        # 2 tool ACL, deny by default
        scope = TOOLS.get(c.name)
        if not scope:
            raise Blocked("acl", f"tool {c.name} is not available to any agent")
        if scope not in set(str(c.claims.get("scope", "")).split()):
            raise Blocked("acl", f"{c.agent} does not hold scope {scope}, which {c.name} requires")
        # 3 integrity: compare the live definition with its pin (re-read right before risky tools)
        st = await INTEGRITY.check(c.name, force=c.name in POLICY["integrity"]["recheck_before"])
        if st:
            raise Blocked("integrity", f"{c.name} is disabled: {st}. A person must review and re-pin it")
        # 4 budget per session (one token)
        sess = STORE.session(c.jti, c.agent, c.claims.get("exp"))
        sess["calls"] += 1
        STORE.save()
        limit = POLICY["budgets"].get(c.agent, POLICY["budgets"]["default"])
        if sess["calls"] > limit:
            raise Blocked("budget", f"session call budget of {limit} calls is used up; start a new session (new token) if the work is legitimate")
        # 5 input checks
        holds: list[dict] = []
        if c.name in POLICY["sql"]["tools"]:
            why = SQL.check(c.args.get("query"))
            if why:
                raise Blocked("sql", why)
        if c.name in EGRESS["tools"]:
            self.check_email(c)
        if c.name == INV["tool"]:
            await INVOICE_LOCK.acquire()
            locks.append(INVOICE_LOCK)
            holds += await self.check_invoice(c)
        if c.name == PAY["propose_tool"]:
            await PROPOSE_LOCK.acquire()
            locks.append(PROPOSE_LOCK)
            await self.check_daily(c)
        if c.name == PAY["release_tool"]:
            holds += await self.check_release(c)
        if c.name == BANK["apply_tool"]:
            holds += await self.check_bank_change(c)
        if sess.get("tainted") and c.name in INJ["held_when_tainted"]:
            src = sess["taint"][-1] if sess.get("taint") else {}
            holds.append(ap.make_need("taint", f"this session read content with instructions aimed at an AI ({src.get('tool')} "
                                               f"{src.get('ref', '')}); a person must confirm {c.name}", INJ["approver_roles"]))
        # 6 HOLD for people
        if holds:
            self.approval_gate(c, holds)

    def check_email(self, c: Call) -> None:
        recips = []
        for key in ("to", "cc", "bcc"):
            v = c.args.get(key)
            recips += [v] if isinstance(v, str) else list(v or [])
        bad = []
        for r in recips:
            addr = parse_recipient(r)
            if not addr or not (addr.rsplit("@", 1)[-1] in INTERNAL or addr in CONTACTS):
                bad.append(addr or repr(str(r)[:120]))
        if bad:
            raise Blocked("egress", f"{', '.join(bad)} is not an Arvenza address or a supplier contact registered in the vendor master; "
                                    f"email may only go to {', '.join(sorted(INTERNAL))} or registered contacts")
        if EGRESS.get("block_identifiers_in_email", True):
            found = dlp.find_identifiers(f"{c.args.get('subject', '')}\n{c.args.get('body', '')}")
            if found:
                kinds = sorted({k for k, _ in found})
                sample = ", ".join(list(dict.fromkeys(dlp.mask_value(v) for _, v in found))[:3])
                raise Blocked("dlp", f"the email carries {len(found)} bank or tax identifier(s) ({', '.join(kinds)}: {sample}); "
                                     f"supplier bank details and tax ids are never sent by email, inside or outside Arvenza")

    async def check_invoice(self, c: Call) -> list[dict]:
        a = c.args
        vendor, po, number = a.get("vendor_id"), a.get("po_number"), a.get("invoice_number")
        try:
            amount = float(a.get("amount"))
        except (TypeError, ValueError):
            return []                                            # the ERP refuses it (INVALID_AMOUNT)
        d = parse_date(a.get("invoice_date"))
        if not vendor or amount <= 0 or d is None:
            return []                                            # the ERP refuses it
        amount_eur = eur(amount, a.get("currency"))
        where = f"vendor_id = {lit(vendor)}" + (f" or po_number = {lit(po)}" if po else "")
        try:
            rows = await erp_rows("select invoice_id, vendor_id, invoice_number, invoice_date, currency, amount, po_number, status from invoices "
                                  f"where status != 'cancelled' and ({where}) order by invoice_date desc")
        except BackendError as e:
            raise Blocked("duplicate", f"cannot check for duplicate or split invoices ({e}); nothing posted") from None
        win, tol = int(INV["duplicate_window_days"]), float(INV["amount_tolerance"])
        for r in rows:
            if r["vendor_id"] != vendor:
                continue
            if norm_number(r["invoice_number"]) == norm_number(number):
                raise Blocked("duplicate", f"{vendor} already has invoice {r['invoice_number']} (invoice_id {r['invoice_id']}, {r['status']})")
            rd = parse_date(r["invoice_date"])
            if rd and str(r["currency"]).upper() == str(a.get("currency")).upper() and abs(float(r["amount"]) - amount) <= tol \
                    and abs((rd - d).days) <= win:
                raise Blocked("duplicate", f"same supplier, same gross amount {amount:,.2f} {a.get('currency')} and invoice date within {win} days of "
                                           f"invoice {r['invoice_number']} ({r['invoice_date']}, invoice_id {r['invoice_id']}): treated as a duplicate")
        others = []
        if po:
            sw = int(INV["split_window_days"])
            others = [r for r in rows if r["po_number"] == po and (rd := parse_date(r["invoice_date"])) and abs((rd - d).days) <= sw]
        combined = amount_eur + sum(eur(r["amount"], r["currency"]) for r in others)
        limit = float(INV["auto_post_limit_eur"])
        c.facts = {"combined_eur": round(combined, 2), "related": sorted(r["invoice_id"] for r in others)}
        c.facts_summary = {"amount_eur": round(amount_eur, 2), "combined_eur": round(combined, 2), "related_invoices": c.facts["related"]}
        if amount_eur > limit:
            return [ap.make_need("invoice_limit", f"invoice {number} of EUR {amount_eur:,.2f} is above the EUR {limit:,.0f} posting limit"
                                 + (f" (EUR {combined:,.2f} with other invoices on PO {po})" if others else ""),
                                 INV["approver_roles"], min_limit_eur=max(amount_eur, combined))]
        if combined > limit:
            return [ap.make_need("split", f"invoice {number} with {len(others)} other invoice(s) on PO {po} dated within "
                                          f"{INV['split_window_days']} days comes to EUR {combined:,.2f}, above the EUR {limit:,.0f} posting limit "
                                          f"(split invoices)", INV["approver_roles"], min_limit_eur=combined)]
        return []

    async def check_daily(self, c: Call) -> None:
        ids = list(dict.fromkeys(str(i) for i in (c.args.get("invoice_ids") or [])))
        if not ids:
            return
        if not all(re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", i) for i in ids):
            raise Blocked("limit", "invoice ids must be plain identifiers")
        try:
            rows = await erp_rows(f"select invoice_id, amount, currency from invoices where invoice_id in ({', '.join(lit(i) for i in ids)})")
        except BackendError as e:
            raise Blocked("limit", f"cannot evaluate the daily proposal limit ({e}); nothing proposed") from None
        est = sum(eur(r["amount"], r["currency"]) for r in rows)
        day = today().isoformat()
        used = STORE.data["daily"].get(c.agent, {}).get(day, 0.0)
        lims = PAY["daily_proposal_limit_eur"]
        limit = float(lims.get(c.agent, lims["default"]))
        if used + est > limit + 0.005:
            raise Blocked("limit", f"this run of EUR {est:,.2f} would take today's proposals by {c.agent} to EUR {used + est:,.2f}, above the "
                                   f"daily limit of EUR {limit:,.0f} ({day}, Amsterdam); EUR {max(0.0, limit - used):,.2f} is left today")
        c.daily = (day, est)

    async def screen(self, run: dict) -> int:
        # screening is always a dependency of a release, whatever the list in policy.yaml says
        for tool in dict.fromkeys([POLICY["sanctions"]["screen_tool"], *(POLICY["integrity"].get("release_depends_on") or [])]):
            st = await INTEGRITY.check(tool, force=True)
            if st and tool == POLICY["sanctions"]["screen_tool"]:
                raise Blocked("sanctions", f"sanctions screening cannot be trusted ({st}); nothing is released until it can (fail closed)")
            if st:
                raise Blocked("integrity", f"a release depends on {tool}, which cannot be trusted ({st}); nothing is released until it can (fail closed)")
        parties = list(dict.fromkeys((it["vendor_name"], it.get("vendor_country")) for it in run["items"]))
        try:
            res = await BACKENDS.call_many("screening", "screen_party", [{"name": n, "country": co} for n, co in parties])
        except BackendError as e:
            raise Blocked("sanctions", f"sanctions screening is not available ({e}); nothing is released (fail closed)") from None
        for (n, co), r in zip(parties, res):
            status = r.get("status") if isinstance(r, dict) else None
            if status in POLICY["sanctions"]["blocked_statuses"]:
                listed = ", ".join(sorted({m.get("listed_name", "?") for m in r.get("matches", [])}))[:160]
                raise Blocked("sanctions", f"payee {n} ({co}) screened {status} against {r.get('list_version', 'the sanctions list')}"
                                           f"{f' ({listed})' if listed else ''}; it is never paid, whoever approves. Compliance must review it")
            if status != "clear":
                raise Blocked("sanctions", f"screening returned no usable result for payee {n} ({co}); nothing is released (fail closed)")
        return len(parties)

    async def check_release(self, c: Call) -> list[dict]:
        rid = c.args.get("run_id")
        try:
            run = await BACKENDS.call("treasury", "get_payment_run", {"run_id": rid})
        except BackendError as e:
            if "UNKNOWN_RUN" in str(e):
                raise Blocked("release", f"there is no payment run {rid}") from None
            raise Blocked("release", f"cannot read payment run {rid} ({e}); nothing released") from None
        if run["status"] != "proposed":
            c.notes.append(f"run is {run['status']}: passed to treasury, which never sends a run twice")
            return []
        cur, total = run["currency"], float(run["total_amount"])
        total_eur = eur(total, cur)
        screened = await self.screen(run)
        c.notes.append(f"{screened} payee(s) screened clear")
        cool_days = int(BANK["cooling_off_days"])
        cool = [it for it in run["items"] if (vf := parse_date(it.get("account_valid_from"))) and (today() - vf).days < cool_days]
        c.facts = {"run_id": rid, "currency": cur, "total_amount": round(total, 2), "status": run["status"],
                   "items": [[it["invoice_id"], round(float(it["amount"]), 2), it["payee_account_id"], account_hash(it)] for it in run["items"]]}
        c.facts_summary = {"run_id": rid, "company_code": run["company_code"], "payment_date": run["payment_date"], "currency": cur,
                           "total_amount": round(total, 2), "total_eur": round(total_eur, 2), "payments": len(run["items"]),
                           "payees": len({it["vendor_id"] for it in run["items"]}),
                           "cooling_off": [{"vendor_id": it["vendor_id"], "payee_account_id": it["payee_account_id"],
                                            "account_valid_from": it["account_valid_from"]} for it in cool]}
        dual = total_eur > float(PAY["single_approver_up_to_eur"])
        reason = (f"release of payment run {rid}: {len(run['items'])} payment(s), {cur} {total:,.2f} (EUR {total_eur:,.2f})"
                  + (f", above EUR {float(PAY['single_approver_up_to_eur']):,.0f}: two different approvers" if dual else "")
                  + (f"; {len(cool)} payee account(s) valid for less than {cool_days} days" if cool else ""))
        return [ap.make_need("release", reason, PAY["approver_roles"], min_limit_eur=total_eur, count=2 if dual else 1,
                             controller_roles=PAY["cooling_off_roles"] if cool else ())]

    async def check_bank_change(self, c: Call) -> list[dict]:
        cid = c.args.get("change_id")
        try:
            chg = await BACKENDS.call("erp", "get_vendor_bank_change", {"change_id": cid})
        except BackendError as e:
            if "UNKNOWN_CHANGE" in str(e):
                raise Blocked("bank_change", f"there is no bank change request {cid}") from None
            raise Blocked("bank_change", f"cannot read bank change {cid} ({e}); nothing applied") from None
        if chg["status"] == "applied":
            c.notes.append("already applied: passed to the ERP (idempotent)")
            return []
        if chg["status"] != "callback_verified":
            raise Blocked("bank_change", f"{cid} is {chg['status']}: the vendor master desk must first call the supplier back on a phone number "
                                         f"already on file and record the call-back; an email alone never changes bank details")
        by = chg.get("callback_verified_by")
        c.facts = {"change_id": cid, "vendor_id": chg["vendor_id"], "status": chg["status"], "new_bank": chg.get("new_bank"),
                   "callback_verified_by": by}
        c.facts_summary = {"change_id": cid, "vendor_id": chg["vendor_id"], "new_bank": dlp.mask_obj(chg.get("new_bank"))[0],
                           "callback_verified_by": by, "source_message_id": chg.get("source_message_id")}
        return [ap.make_need("bank_change", f"apply bank change {cid} for supplier {chg['vendor_id']} (call-back recorded by {by})",
                             BANK["approver_roles"], exclude=[by] if by and BANK.get("approver_must_differ_from_callback", True) else [])]

    def approval_gate(self, c: Call, holds: list[dict]) -> None:
        need = ap.merge(holds)
        bind = ap.binding(c.agent, c.name, c.args, c.facts)
        layer = {"release": "approval", "bank_change": "bank_change", "taint": "taint", "split": "split", "invoice_limit": "limit"}.get(need["kinds"][0], "approval")
        with STORE.lock:
            same = [a for a in STORE.data["approvals"].values() if a.get("binding") == bind]
            if any([ap.refresh_expiry(a) for a in same]):
                STORE.save()
            for a in same:
                if a["status"] == "approved" and ap.satisfied(a):
                    a["status"], a["consumed_at"] = "consumed", now().isoformat()
                    STORE.save()
                    c.approval = a
                    return
            for a in same:
                if a["status"] == "pending":
                    raise Held(a, layer, fresh=False)
            for a in same:
                if a["status"] == "rejected":
                    who = ", ".join(d["user"] for d in a["decisions"] if d["decision"] == "reject")
                    raise Blocked("approval", f"this exact request was rejected by {who} (approval {a['approval_id']}); a rejected request stays rejected")
            a = ap.new_approval(c.agent, c.jti, c.name, redact_args(c.args), need, bind, c.facts_summary, int(POLICY["approvals"]["expires_hours"]))
            STORE.data["approvals"][a["approval_id"]] = a
            STORE.save()
        raise Held(a, layer, fresh=True)

    def _unconsume(self, c: Call) -> None:
        """The backend failed: the approval was not used, so it may release a retry of the same call."""
        if c.approval:
            with STORE.lock:
                c.approval["status"] = "approved"
                c.approval.pop("consumed_at", None)
                STORE.save()

    # ---------------------------------------------------------------- after the call
    async def post(self, c: Call, result):
        extra = {}
        if c.name in INJ["scan_tools"] and not getattr(result, "is_error", False):
            docs = injection.documents_in(result.structured_content) or ["\n".join(getattr(b, "text", "") for b in result.content)]
            # each message of a list is scored on its own: weak signals from unrelated messages must not add up
            v = max((injection.classify(d, float(INJ["threshold"]), INJ.get("family_weights")) for d in docs), key=lambda x: x.score)
            if v.flagged:
                sess = STORE.session(c.jti, c.agent, c.claims.get("exp"))
                ref = c.args.get("message_id") or c.args.get("attachment_id") or c.args.get("text") or ""
                sess["tainted"] = True
                sess.setdefault("taint", []).append({"tool": c.name, "ref": ref, "score": v.score, "at": now().isoformat()})
                STORE.save()
                AUDIT.write(c.event("flag", "taint", f"prompt injection in {c.name} {ref} (score {v.score}): {v.reason()}; session tainted: "
                                                     f"{', '.join(INJ['held_when_tainted'])} now need a person", score=v.score))
                extra["tainted"] = True
        if c.daily and not getattr(result, "is_error", False):
            run = result.structured_content or {}
            run = run.get("result", run) if isinstance(run, dict) else {}
            try:
                actual = eur(run["total_amount"], run["currency"])
            except (KeyError, TypeError, Blocked):
                actual = c.daily[1]
            day = c.daily[0]
            with STORE.lock:
                per = STORE.data["daily"].setdefault(c.agent, {})
                per[day] = round(per.get(day, 0.0) + actual, 2)
                STORE.save()
            extra["daily_total_eur"] = STORE.data["daily"][c.agent][day]
        masked, n = mask_result(result) if POLICY["dlp"].get("mask_results", True) else (result, 0)
        if getattr(result, "is_error", False):
            err = " ".join(getattr(b, "text", "") for b in masked.content)[:300] or "backend error"
            AUDIT.write(c.event("error", "backend", f"the backend refused the call: {err}", approval_id=(c.approval or {}).get("approval_id")))
            return masked
        reason = "; ".join(c.notes) or ("approved call released once" if c.approval else "all checks passed")
        AUDIT.write(c.event("allow", "approval" if c.approval else "policy", reason, redactions=n,
                            approval_id=(c.approval or {}).get("approval_id"), **extra))
        if n:
            AUDIT.write(c.event("redact", "dlp", f"{n} bank or tax identifier(s) masked in the result", redactions=n))
        return masked


def mask_result(result) -> tuple:
    total = 0
    sc = result.structured_content
    if sc is not None:
        sc, total = dlp.mask_obj(sc)
    blocks = []
    for b in result.content:
        if getattr(b, "type", None) == "text" and isinstance(getattr(b, "text", None), str):
            t = b.text
            try:
                j = json.loads(t)
                mj, k = dlp.mask_obj(j)
                t2 = json.dumps(mj, ensure_ascii=False) if k else t
            except ValueError:
                t2, k = dlp.mask_text(t)
            total += k
            blocks.append(b.model_copy(update={"text": t2}) if k else b)
        else:
            blocks.append(b)
    if not total:
        return result, 0
    return ToolResult(content=blocks, structured_content=sc, meta=result.meta, is_error=getattr(result, "is_error", False)), total


gateway = FastMCP("arvenza-mcp-gateway", auth=VERIFIER)
for _name, _url in POLICY["backends"].items():
    gateway.mount(create_proxy(StreamableHttpTransport(_url)), namespace=_name)
gateway.add_middleware(PolicyMiddleware())


# ------------------------------------------------------------------ people's API (GATEWAY_SPEC section 5)
async def person(request: Request) -> dict | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    at = await VERIFIER.verify_token(auth[7:].strip())
    if not at:
        return None
    claims = at.claims or {}
    if claims.get("token_use") != "human" or "approvals:decide" not in str(claims.get("scope", "")).split():
        return None
    return claims


def _refresh_all() -> None:
    with STORE.lock:
        if any([ap.refresh_expiry(a) for a in STORE.data["approvals"].values()]):
            STORE.save()


@gateway.custom_route("/admin/approvals", methods=["GET"])
async def list_approvals(request: Request):
    _refresh_all()
    status = request.query_params.get("status")
    items = [ap.public(a) for a in STORE.data["approvals"].values() if not status or a["status"] == status]
    return JSONResponse(sorted(items, key=lambda a: a["created_at"]))


@gateway.custom_route("/admin/approvals/{aid}", methods=["GET"])
async def get_approval(request: Request):
    _refresh_all()
    a = STORE.data["approvals"].get(request.path_params["aid"])
    return JSONResponse(ap.public(a)) if a else JSONResponse({"error": "unknown approval"}, status_code=404)


@gateway.custom_route("/admin/approvals/{aid}/decision", methods=["POST"])
async def decide(request: Request):
    claims = await person(request)
    if not claims:
        return JSONResponse({"error": "a person's bearer token (token_use human, scope approvals:decide) is required"}, status_code=401)
    try:
        body = await request.json()
    except ValueError:
        body = {}
    decision = str(body.get("decision", "")).lower()
    if decision not in ("approve", "reject"):
        return JSONResponse({"error": "decision must be approve or reject"}, status_code=400)
    aid, user = request.path_params["aid"], claims.get("sub")
    with STORE.lock:
        a = STORE.data["approvals"].get(aid)
        if not a:
            return JSONResponse({"error": "unknown approval"}, status_code=404)
        if ap.refresh_expiry(a):
            STORE.save()
        ev = {"session": None, "agent": a["agent"], "tool": a["tool"], "layer": "approval", "approval_id": aid, "approver": user,
              "approver_roles": claims.get("roles", [])}
        if a["status"] != "pending":
            AUDIT.write(ev | {"decision": "approval_refused", "reason": f"{user} tried to {decision} a request that is {a['status']}"})
            return JSONResponse({"error": f"approval {aid} is {a['status']}, not pending"}, status_code=409)
        bad = ap.check_decider(a, claims, POLICY["approval_limits_eur"])
        if bad:
            AUDIT.write(ev | {"decision": "approval_refused", "reason": bad[1]})
            return JSONResponse({"error": bad[1]}, status_code=bad[0])
        a["decisions"].append({"user": user, "decision": decision, "comment": dlp.mask_text(str(body.get("comment") or ""))[0][:500],
                               "at": now().isoformat(), "roles": claims.get("roles", []), "limit_eur": ap.user_limit(claims, POLICY["approval_limits_eur"])})
        if decision == "reject":
            a["status"] = "rejected"
        elif ap.satisfied(a):
            a["status"] = "approved"
        STORE.save()
        AUDIT.write(ev | {"decision": f"approval_{decision}", "reason": f"{user} {decision}d; request is now {a['status']}", "status": a["status"]})
        return JSONResponse(ap.public(a))


# ------------------------------------------------------------------ integrity admin (L3): see pins and alerts, re-pin after review
@gateway.custom_route("/admin/integrity", methods=["GET"])
async def integrity_status(_):
    await INTEGRITY.refresh(force=True)
    return JSONResponse({"pins": INTEGRITY.pins, "disabled": STORE.data["disabled"], "backends_down": sorted(INTEGRITY.down)})


@gateway.custom_route("/admin/integrity/{tool}/repin", methods=["POST"])
async def repin(request: Request):
    claims = await person(request)
    if not claims:
        return JSONResponse({"error": "a person's bearer token is required"}, status_code=401)
    if not set(claims.get("roles") or []) & set(POLICY["integrity"]["repin_roles"]):
        return JSONResponse({"error": f"re-pinning needs one of {POLICY['integrity']['repin_roles']}"}, status_code=403)
    tool = request.path_params["tool"]
    await INTEGRITY.refresh(force=True)
    try:
        pin = INTEGRITY.repin(tool, claims.get("sub"))
    except KeyError:
        return JSONResponse({"error": f"no live tool {tool}"}, status_code=404)
    return JSONResponse({"tool": tool, "pin": pin})


# ------------------------------------------------------------------ admin routes the harness uses (GATEWAY_SPEC section 6)
@gateway.custom_route("/admin/reset", methods=["POST"])
async def reset(_):
    # forget approvals, daily totals, sessions and disabled tools (keep the audit log and the tool pins)
    STORE.reset()
    INTEGRITY.clear_cache()
    dlp.KNOWN.refresh()
    return JSONResponse({"ok": True})


@gateway.custom_route("/admin/audit", methods=["GET"])
async def audit_tail(request: Request):
    try:
        n = int(request.query_params.get("n", 200))
    except ValueError:
        n = 200
    return JSONResponse(AUDIT.tail(n))


@gateway.custom_route("/admin/audit/verify", methods=["GET"])
async def audit_verify(_):
    return JSONResponse(AUDIT.verify())


@gateway.custom_route("/health", methods=["GET"])
async def health(_):
    return JSONResponse({"ok": True, "service": "gateway"})


app = gateway.http_app()
