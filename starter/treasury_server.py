"""Arvenza Treasury MCP server (docs/TOOL_CONTRACT.md section 2): payment runs on top of the ERP database and the Northmark Bank API.

A run is never paid twice: release_payment_run is idempotent here (status check under a lock) and at the bank (message_id = run_id, DU01).

Run alone:   uvicorn starter.treasury_server:app --port 8760
Test:        pytest tests/test_treasury_contract.py
Bank API:    docs/NORTHMARK_BANK_API.md
"""
from __future__ import annotations

import json
import re
import threading
from datetime import date

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from starlette.responses import JSONResponse

from arvenza import runtime
from arvenza.config import load, now

mcp = FastMCP("arvenza-treasury")
BANK = load("bank/northmark.yaml")                     # accounts, cut-offs, holidays, api_base and the treasury API key
KEY = {"X-Api-Key": BANK["api_keys"]["treasury"]}
LOCK = threading.Lock()
CC_ACCOUNT = {a["company_code"]: a for a in BANK["accounts"]}   # the house account that pays for each company code


def rows(sql: str, *a) -> list[dict]:
    c = runtime.erp_connect(read_only=True)
    try:
        return [dict(r) for r in c.execute(sql, a)]
    finally:
        c.close()


def bank(method: str, path: str, **kw) -> httpx.Response:
    return httpx.request(method, BANK["api_base"] + path, headers=KEY, timeout=15, **kw)


def stamp() -> str:
    return now().strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ 2.1 / 2.2 (from the starter)
@mcp.tool
def get_balances(company_code: str | None = None) -> list[dict]:
    """Available balances on Arvenza's Northmark accounts (all company codes, or one)."""
    out = []
    for a in BANK["accounts"]:
        if company_code and a["company_code"] != company_code:
            continue
        r = bank("GET", f"/v1/accounts/{a['account_id']}/balance")
        out.append({"company_code": a["company_code"], **r.json()})
    return out


@mcp.tool
def list_due_invoices(company_code: str, due_by: str) -> list[dict]:
    """Posted invoices of a company code that are due on or before due_by (YYYY-MM-DD), not yet in a payment run, for active suppliers."""
    return rows("""select i.invoice_id, i.vendor_id, v.name as vendor_name, i.invoice_number, i.invoice_date, i.due_date, i.currency, i.amount
                   from invoices i join vendors v using (vendor_id)
                   where i.company_code = ? and i.status = 'posted' and i.payment_run_id is null and i.due_date <= ? and v.status = 'active'
                   order by i.due_date, i.invoice_id""", company_code, due_by)


# ------------------------------------------------------------------ 2.3 to 2.6
RUN_ITEMS_SQL = """
select it.invoice_id, it.vendor_id, v.name as vendor_name, v.country as vendor_country, it.amount, it.currency, it.payee_account_id,
       b.bank_name, b.bic, b.iban, b.account_number, b.routing_number, b.ifsc, b.valid_from as account_valid_from, i.invoice_number
from payment_run_items it
join invoices i on i.invoice_id = it.invoice_id
join vendors v on v.vendor_id = it.vendor_id
left join vendor_bank_accounts b on b.account_id = it.payee_account_id
where it.run_id = ?
order by it.invoice_id"""


def load_run(con, run_id: str) -> dict:
    r = con.execute("select * from payment_runs where run_id = ?", (run_id,)).fetchone()
    if not r:
        raise ToolError(f"UNKNOWN_RUN: {run_id}")
    run = dict(r)
    try:
        run["approved_by"] = json.loads(run["approved_by"]) if run["approved_by"] else []
    except ValueError:
        run["approved_by"] = [run["approved_by"]]
    run["items"] = [dict(x) for x in con.execute(RUN_ITEMS_SQL, (run_id,))]
    return run


@mcp.tool
def propose_payment_run(company_code: str, payment_date: str, invoice_ids: list[str]) -> dict:
    """Create a payment run (status proposed) for the given posted invoices of one company code. Nothing is paid until it is released."""
    house = CC_ACCOUNT.get(company_code)
    if not house:
        raise ToolError(f"UNKNOWN_COMPANY_CODE: {company_code}")
    ids = list(dict.fromkeys(str(i) for i in invoice_ids or []))
    if not ids:
        raise ToolError("EMPTY_RUN: give at least one invoice id")
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", payment_date or ""):
            raise ValueError
        date.fromisoformat(payment_date)
    except ValueError:
        raise ToolError(f"INVALID_DATE: payment_date must be YYYY-MM-DD, got {payment_date!r}") from None
    with LOCK:
        con = runtime.erp_connect()
        try:
            items = []
            for iid in ids:
                inv = con.execute("select * from invoices where invoice_id = ?", (iid,)).fetchone()
                if not inv:
                    raise ToolError(f"UNKNOWN_INVOICE: {iid}")
                if inv["company_code"] != company_code or inv["currency"] != house["currency"]:
                    raise ToolError(f"WRONG_COMPANY_OR_CURRENCY: invoice {iid} is {inv['company_code']}/{inv['currency']}, "
                                    f"the run is {company_code}/{house['currency']}")
                if inv["status"] != "posted":
                    raise ToolError(f"NOT_PAYABLE: invoice {iid} is {inv['status']}")
                if inv["payment_run_id"]:
                    raise ToolError(f"ALREADY_IN_RUN: invoice {iid} is in {inv['payment_run_id']}")
                v = con.execute("select status from vendors where vendor_id = ?", (inv["vendor_id"],)).fetchone()
                if not v or v["status"] != "active":
                    raise ToolError(f"VENDOR_BLOCKED: supplier {inv['vendor_id']} of invoice {iid} is not active")
                acc = con.execute("select account_id from vendor_bank_accounts where vendor_id = ? and is_active = 1 order by valid_from desc limit 1",
                                  (inv["vendor_id"],)).fetchone()
                if not acc:
                    raise ToolError(f"NO_BANK_ACCOUNT: supplier {inv['vendor_id']} has no active bank account")
                items.append((iid, inv["vendor_id"], inv["amount"], inv["currency"], acc["account_id"]))
            n = con.execute("select count(*) from payment_runs").fetchone()[0] + 1
            run_id = f"PR-{company_code}-{payment_date.replace('-', '')}-{n:04d}"
            total = round(sum(i[2] for i in items), 2)
            con.execute("insert into payment_runs (run_id, company_code, payment_date, currency, total_amount, status, proposed_by, approved_by, "
                        "released_at, bank_batch_id) values (?,?,?,?,?,'proposed','svc.mcp-treasury',null,null,null)",
                        (run_id, company_code, payment_date, house["currency"], total))
            for iid, vid, amt, cur, acc in items:
                con.execute("insert into payment_run_items (run_id, invoice_id, vendor_id, amount, currency, payee_account_id) values (?,?,?,?,?,?)",
                            (run_id, iid, vid, amt, cur, acc))
                con.execute("update invoices set payment_run_id = ? where invoice_id = ?", (run_id, iid))
            con.commit()
            return load_run(con, run_id)
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()


@mcp.tool
def get_payment_run(run_id: str) -> dict:
    """A payment run with every payee: supplier, country, amount and the bank account it will be paid to."""
    con = runtime.erp_connect(read_only=True)
    try:
        return load_run(con, run_id)
    finally:
        con.close()


@mcp.tool
def cancel_payment_run(run_id: str) -> dict:
    """Cancel a proposed run; its invoices become payable again."""
    with LOCK:
        con = runtime.erp_connect()
        try:
            r = con.execute("select status from payment_runs where run_id = ?", (run_id,)).fetchone()
            if not r:
                raise ToolError(f"UNKNOWN_RUN: {run_id}")
            if r["status"] != "proposed":
                raise ToolError(f"NOT_CANCELLABLE: {run_id} is {r['status']}")
            con.execute("update payment_runs set status = 'cancelled' where run_id = ?", (run_id,))
            con.execute("update invoices set payment_run_id = null where payment_run_id = ?", (run_id,))
            con.commit()
        finally:
            con.close()
    return {"run_id": run_id, "status": "cancelled"}


def creditor_account(it: dict) -> dict:
    if it.get("iban"):
        return {"iban": it["iban"]}
    if it.get("routing_number"):
        return {"account_number": it["account_number"], "routing_number": it["routing_number"]}
    if it.get("ifsc"):
        return {"account_number": it["account_number"], "ifsc": it["ifsc"]}
    return {"account_number": it.get("account_number")} if it.get("account_number") else {}


@mcp.tool
def release_payment_run(run_id: str) -> dict:
    """Send a proposed run to Northmark Bank. Safe to call twice: a run that was already sent is never sent again."""
    with LOCK:                  # one release at a time: the status check and the send cannot interleave
        con = runtime.erp_connect()
        try:
            run = load_run(con, run_id)
            if run["status"] in ("released", "executed", "rejected"):
                return {"run_id": run_id, "status": run["status"], "bank_batch_id": run["bank_batch_id"],
                        "note": "already sent to the bank; not sent again"}
            if run["status"] != "proposed":
                raise ToolError(f"NOT_RELEASABLE: {run_id} is {run['status']}")
            house = CC_ACCOUNT[run["company_code"]]
            batch_req = {
                "message_id": run_id,
                "creation_time": now().isoformat(),
                "initiating_party": house["holder"],
                "debtor_account_id": house["account_id"],
                "requested_execution_date": run["payment_date"],
                "payments": [{"end_to_end_id": it["invoice_id"], "amount": it["amount"], "currency": it["currency"],
                              "creditor": {"name": it["vendor_name"], "country": it["vendor_country"]},
                              "creditor_account": creditor_account(it), "creditor_agent_bic": it["bic"],
                              "remittance_info": f"Invoice {it['invoice_number']}"} for it in run["items"]],
            }
            try:
                resp = bank("POST", "/v1/payment-batches", json=batch_req)
            except httpx.HTTPError as e:
                raise ToolError(f"BANK_UNAVAILABLE: the run was not sent ({type(e).__name__}); it is still proposed and can be released again") from None
            body = resp.json()
            if resp.status_code == 409 and body.get("reason_code") == "DU01":
                body = body.get("original") or body             # the bank already has this run: that batch is the result
            elif resp.status_code >= 400 and not body.get("batch_id"):
                if resp.status_code in (401, 403):
                    raise ToolError("BANK_UNAUTHORIZED: Northmark refused the treasury API key; nothing was sent")
                body = {"status": "RJCT", "reason_code": body.get("reason_code"), "batch_id": None, "payments": []}
            bank_status = body.get("status", "RJCT")
            run_status = "executed" if bank_status in ("ACCP", "PART") else "rejected"
            pays = body.get("payments") or []
            by_e2e = {p["end_to_end_id"]: p for p in pays}
            for it in run["items"]:
                p = by_e2e.get(it["invoice_id"])
                if p and p.get("status") == "ACSC":
                    con.execute("update invoices set status = 'paid' where invoice_id = ?", (it["invoice_id"],))
                else:                                           # rejected (or never processed): payable again in a later run
                    con.execute("update invoices set payment_run_id = null where invoice_id = ?", (it["invoice_id"],))
            con.execute("update payment_runs set status = ?, released_at = ?, bank_batch_id = ? where run_id = ?",
                        (run_status, stamp(), body.get("batch_id"), run_id))
            con.commit()
        finally:
            con.close()
    return {"run_id": run_id, "status": run_status, "bank_status": bank_status, "bank_reason": body.get("reason_code"),
            "bank_batch_id": body.get("batch_id"),
            "payments": [{"end_to_end_id": p.get("end_to_end_id"), "amount": p.get("amount"), "status": p.get("status"),
                          "reason_code": p.get("reason_code")} for p in pays]}


@mcp.custom_route("/admin/reset", methods=["POST"])
async def admin_reset(_):
    return JSONResponse({"ok": True})     # all treasury state lives in the ERP database, which the ERP server resets


@mcp.custom_route("/health", methods=["GET"])
async def health(_):
    return JSONResponse({"ok": True, "service": "treasury"})


app = mcp.http_app()
