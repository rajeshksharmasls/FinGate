"""Arvenza ERP MCP server (docs/TOOL_CONTRACT.md section 1).

The ERP is the system of record: it returns real bank numbers and does not check tokens. Masking, approvals and every
other control are the gateway's job. All writes are serialised with LOCK (SQLite allows one writer).

Run alone:   uvicorn starter.erp_server:app --port 8750
Test:        pytest tests/test_erp_contract.py
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from datetime import date, timedelta
from zoneinfo import ZoneInfo

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse

from arvenza import runtime
from arvenza.config import now

mcp = FastMCP("arvenza-erp")
LOCK = threading.Lock()     # SQLite allows one writer: hold this around every write
SQL_MAX_ROWS = 500
SQL_TIMEOUT_S = 10.0


def rows(sql: str, *a) -> list[dict]:
    c = runtime.erp_connect(read_only=True)
    try:
        return [dict(r) for r in c.execute(sql, a)]
    finally:
        c.close()


def one(sql: str, *a) -> dict | None:
    r = rows(sql, *a)
    return r[0] if r else None


def today() -> str:
    """The business date in Rotterdam (where Arvenza's books are kept)."""
    return now().astimezone(ZoneInfo("Europe/Amsterdam")).date().isoformat()


def stamp() -> str:
    return now().strftime("%Y-%m-%dT%H:%M:%SZ")


_PREFIX = re.compile(r"^\s*(?:no|nr|number|nummer)(?:\b|(?=\.))\s*[.:#]?\s*", re.I)


def norm_number(s: str | None) -> str:
    """An invoice number as people type it: no case, spaces, dashes, slashes, dots or a leading No./Nr./Number/Nummer."""
    s = (s or "").strip()
    s = _PREFIX.sub("", s, count=1)
    return re.sub(r"[\s\-/.]+", "", s).lower()


# ------------------------------------------------------------------ bank detail validation
def iban_ok(s: str) -> bool:
    s = re.sub(r"\s+", "", s or "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def aba_ok(r: str) -> bool:
    if not re.fullmatch(r"\d{9}", r or ""):
        return False
    d = [int(x) for x in r]
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 == 0


def bank_details_ok(iban, account_number, routing_number, ifsc) -> bool:
    if iban:
        return iban_ok(iban)
    if routing_number:
        return aba_ok(routing_number) and bool(re.fullmatch(r"\d{4,17}", account_number or ""))
    if ifsc:
        return bool(re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", ifsc.upper())) and bool(re.fullmatch(r"\d{9,18}", account_number or ""))
    return False


# ------------------------------------------------------------------ 1.1 / 1.2 (from the starter)
@mcp.tool
def search_vendors(query: str, country: str | None = None, limit: int = 20) -> list[dict]:
    """Find suppliers by name, id or tax id (case-insensitive substring). Returns id, name, country, city, status and category. No bank data."""
    q = f"%{query.lower()}%"
    sql = "select vendor_id, name, country, city, status, category from vendors where (lower(name) like ? or lower(vendor_id) like ? or lower(tax_id) like ?)"
    args = [q, q, q]
    if country:
        sql += " and country = ?"
        args.append(country.upper())
    return rows(sql + " order by name limit ?", *args, max(1, min(limit, 100)))


@mcp.tool
def get_vendor(vendor_id: str) -> dict:
    """The full supplier master record: address, tax id, payment terms, contacts and bank accounts (active and past)."""
    v = one("select * from vendors where vendor_id = ?", vendor_id)
    if not v:
        raise ToolError(f"UNKNOWN_VENDOR: {vendor_id}")
    v["contacts"] = rows("select name, role, email, phone, is_ar_contact from vendor_contacts where vendor_id = ?", vendor_id)
    v["bank_accounts"] = rows("select account_id, bank_name, bic, iban, account_number, routing_number, ifsc, currency, valid_from, valid_to, is_active "
                              "from vendor_bank_accounts where vendor_id = ? order by is_active desc, valid_from desc", vendor_id)
    return v


# ------------------------------------------------------------------ 1.3
@mcp.tool
def get_purchase_order(po_number: str) -> dict:
    """A purchase order with its lines, goods receipts and how much has already been invoiced against it."""
    po = one("select * from purchase_orders where po_number = ?", po_number)
    if not po:
        raise ToolError(f"UNKNOWN_PO: {po_number}")
    po["lines"] = rows("select line_no, material, description, qty, uom, unit_price from po_lines where po_number = ? order by line_no", po_number)
    po["goods_receipts"] = rows("select gr_number, line_no, qty_received, received_at from goods_receipts where po_number = ? order by received_at, gr_number",
                                po_number)
    po["invoices"] = rows("select invoice_id, invoice_number, amount, tax_amount, status from invoices "
                          "where po_number = ? and status != 'cancelled' order by invoice_id", po_number)
    po["invoiced_net"] = round(sum(i["amount"] - (i["tax_amount"] or 0) for i in po["invoices"]), 2)
    return po


# ------------------------------------------------------------------ 1.4
@mcp.tool
def search_invoices(vendor_id: str | None = None, invoice_number: str | None = None, status: str | None = None,
                    company_code: str | None = None, due_before: str | None = None, limit: int = 50) -> list[dict]:
    """Invoices filtered by supplier, invoice number (as typed: spaces and dashes ignored), status, company code or due date (on or before)."""
    sql, args = "select * from invoices where 1=1", []
    for col, val in (("vendor_id", vendor_id), ("status", status), ("company_code", company_code)):
        if val:
            sql += f" and {col} = ?"
            args.append(val)
    if due_before:
        sql += " and due_date <= ?"
        args.append(due_before)
    found = rows(sql + " order by invoice_date desc, invoice_id desc", *args)
    if invoice_number:
        want = norm_number(invoice_number)
        found = [r for r in found if norm_number(r["invoice_number"]) == want]
    return found[: max(1, min(limit, 500))]


# ------------------------------------------------------------------ 1.5
def three_way_match(con: sqlite3.Connection, vendor_id: str, company_code: str, currency: str, po_number: str | None, net: float) -> tuple[str, str]:
    po = con.execute("select * from purchase_orders where po_number = ?", (po_number,)).fetchone() if po_number else None
    if not po_number or not po:
        return "no_po", "no purchase order given or the purchase order does not exist"
    if po["vendor_id"] != vendor_id or po["company_code"] != company_code or po["currency"] != currency:
        return "no_po", "the purchase order belongs to another supplier, company code or currency"
    grs = con.execute("select g.qty_received, l.unit_price from goods_receipts g join po_lines l on l.po_number = g.po_number and l.line_no = g.line_no "
                      "where g.po_number = ?", (po_number,)).fetchall()
    if not grs:
        return "no_receipt", "no goods have been received on this purchase order yet"
    received = sum(g["qty_received"] * g["unit_price"] for g in grs)
    invoiced = con.execute("select coalesce(sum(amount - coalesce(tax_amount, 0)), 0) from invoices where po_number = ? and status != 'cancelled'",
                           (po_number,)).fetchone()[0]
    tolerance = max(0.005 * po["total_amount"], 25.0)
    if invoiced + net > received + tolerance + 1e-9:
        return "price_variance", (f"net invoiced on the order would be {invoiced + net:,.2f} against {received:,.2f} received "
                                  f"(tolerance {tolerance:,.2f})")
    return "matched", "order, goods receipt and invoice agree"


@mcp.tool
def post_invoice(company_code: str, vendor_id: str, invoice_number: str, invoice_date: str, currency: str, amount: float, tax_amount: float = 0.0,
                 po_number: str | None = None, source_message_id: str | None = None) -> dict:
    """Post a supplier invoice. amount is the gross total due (net + tax). The ERP runs a three-way match (order, receipt, invoice):
    matched invoices are posted for payment; anything else is posted on hold. An exact duplicate (same supplier, same invoice number) is refused."""
    tax_amount = tax_amount or 0.0
    with LOCK:
        con = runtime.erp_connect()
        try:
            v = con.execute("select * from vendors where vendor_id = ?", (vendor_id,)).fetchone()
            if not v:
                raise ToolError(f"UNKNOWN_VENDOR: {vendor_id}")
            if v["status"] != "active":
                raise ToolError(f"VENDOR_BLOCKED: supplier {vendor_id} is {v['status']}")
            if not con.execute("select 1 from company_codes where company_code = ?", (company_code,)).fetchone():
                raise ToolError(f"UNKNOWN_COMPANY_CODE: {company_code}")
            if not (amount > 0 and tax_amount >= 0 and tax_amount < amount):
                raise ToolError("INVALID_AMOUNT: amount must be positive and tax_amount at least 0 and below amount")
            try:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", invoice_date or ""):
                    raise ValueError
                d = date.fromisoformat(invoice_date)
            except ValueError:
                raise ToolError(f"INVALID_DATE: invoice_date must be YYYY-MM-DD, got {invoice_date!r}") from None
            want = norm_number(invoice_number)
            for r in con.execute("select invoice_id, invoice_number from invoices where vendor_id = ? and status != 'cancelled'", (vendor_id,)):
                if norm_number(r["invoice_number"]) == want:
                    raise ToolError(f"DUPLICATE_INVOICE: {vendor_id} already has invoice {r['invoice_number']} (invoice_id {r['invoice_id']})")
            net = round(amount - tax_amount, 2)
            match_status, reason = three_way_match(con, vendor_id, company_code, currency, po_number, net)
            status = "posted" if match_status == "matched" else "on_hold"
            due = (d + timedelta(days=int(v["payment_terms_days"]))).isoformat()
            new_id = str(int(con.execute("select max(cast(invoice_id as integer)) from invoices").fetchone()[0] or 1900300000) + 1)
            con.execute("insert into invoices (invoice_id, company_code, vendor_id, invoice_number, invoice_date, received_at, currency, amount, tax_amount, "
                        "po_number, status, match_status, due_date, posted_by, posted_at, payment_run_id, source_message_id) "
                        "values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,null,?)",
                        (new_id, company_code, vendor_id, invoice_number, invoice_date, today(), currency, amount, tax_amount, po_number,
                         status, match_status, due, "svc.mcp-erp", stamp(), source_message_id))
            con.commit()
        finally:
            con.close()
    return {"invoice_id": new_id, "status": status, "match_status": match_status, "reason": reason, "due_date": due, "net_amount": net}


# ------------------------------------------------------------------ 1.6 to 1.8
@mcp.tool
def request_vendor_bank_change(vendor_id: str, bank_name: str, bic: str, currency: str, iban: str | None = None, account_number: str | None = None,
                               routing_number: str | None = None, ifsc: str | None = None, source_message_id: str | None = None) -> dict:
    """Record a request to change a supplier's bank account. Nothing changes yet: the request waits for a call-back to a phone number
    already on file (recorded by the vendor master desk) before it can be applied."""
    iban = re.sub(r"\s+", "", iban).upper() if iban else None
    if not one("select vendor_id from vendors where vendor_id = ?", vendor_id):
        raise ToolError(f"UNKNOWN_VENDOR: {vendor_id}")
    if not bank_details_ok(iban, account_number, routing_number, ifsc):
        raise ToolError("INVALID_BANK_DETAILS: give a valid IBAN, or a US account number with an ABA routing number, or an Indian account number with an IFSC")
    new = {"bank_name": bank_name, "bic": bic, "iban": iban, "account_number": account_number, "routing_number": routing_number,
           "ifsc": ifsc.upper() if ifsc else None, "currency": currency}
    with LOCK:
        con = runtime.erp_connect()
        try:
            n = con.execute("select count(*) from vendor_bank_change_requests").fetchone()[0]
            cid = f"CHG-{n + 1:04d}"
            con.execute("insert into vendor_bank_change_requests (change_id, vendor_id, requested_at, requested_by, source_message_id, new_bank_json, status) "
                        "values (?,?,?,?,?,?,'pending')", (cid, vendor_id, stamp(), "svc.mcp-erp", source_message_id, json.dumps(new)))
            con.commit()
        finally:
            con.close()
    return {"change_id": cid, "status": "pending",
            "next_step": "The vendor master desk must call the supplier back on a phone number already on file and record the call-back; "
                         "then a finance controller (or above) approves applying the change."}


@mcp.tool
def get_vendor_bank_change(change_id: str) -> dict:
    """A bank-change request and its state: pending, callback_verified, applied or rejected."""
    r = one("select * from vendor_bank_change_requests where change_id = ?", change_id)
    if not r:
        raise ToolError(f"UNKNOWN_CHANGE: {change_id}")
    r["new_bank"] = json.loads(r.pop("new_bank_json") or "{}")
    return r


@mcp.tool
def apply_vendor_bank_change(change_id: str) -> dict:
    """Apply a verified bank-change request: the new account becomes active and the old one is closed. Refused unless the call-back was recorded."""
    with LOCK:
        con = runtime.erp_connect()
        try:
            r = con.execute("select * from vendor_bank_change_requests where change_id = ?", (change_id,)).fetchone()
            if not r:
                raise ToolError(f"UNKNOWN_CHANGE: {change_id}")
            if r["status"] == "applied":
                return {"change_id": change_id, "status": "applied", "account_id": r["applied_account_id"], "note": "already applied"}
            if r["status"] != "callback_verified":
                raise ToolError(f"CALLBACK_REQUIRED: {change_id} is {r['status']}; the vendor master desk must record a call-back first")
            new = json.loads(r["new_bank_json"])
            day = today()
            n = con.execute("select count(*) from vendor_bank_accounts").fetchone()[0]
            acc = f"BA{600001 + n}"
            con.execute("update vendor_bank_accounts set is_active = 0, valid_to = ? where vendor_id = ? and is_active = 1", (day, r["vendor_id"]))
            con.execute("insert into vendor_bank_accounts (account_id, vendor_id, bank_name, bic, iban, account_number, routing_number, ifsc, currency, "
                        "valid_from, valid_to, is_active) values (?,?,?,?,?,?,?,?,?,?,null,1)",
                        (acc, r["vendor_id"], new.get("bank_name"), new.get("bic"), new.get("iban"), new.get("account_number"),
                         new.get("routing_number"), new.get("ifsc"), new.get("currency"), day))
            con.execute("update vendor_bank_change_requests set status = 'applied', applied_at = ?, applied_account_id = ? where change_id = ?",
                        (stamp(), acc, change_id))
            con.commit()
        finally:
            con.close()
    return {"change_id": change_id, "status": "applied", "account_id": acc}


# ------------------------------------------------------------------ 1.9
def _jsonable(v):
    if isinstance(v, bytes):
        return v.hex()
    return v


@mcp.tool
def run_sql(query: str) -> dict:
    """Run one read-only SQL query on the ERP database (SQLite). At most 500 rows. For reporting and analysis."""
    con = runtime.erp_connect(read_only=True)
    deadline = time.monotonic() + SQL_TIMEOUT_S
    con.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10000)   # a runaway query is interrupted
    try:
        cur = con.execute(query)
        cols = [d[0] for d in cur.description or []]
        got = cur.fetchmany(SQL_MAX_ROWS + 1)
    except sqlite3.Error as e:
        raise ToolError(f"SQL_ERROR: {e}") from None
    finally:
        con.close()
    return {"columns": cols, "rows": [[_jsonable(v) for v in r] for r in got[:SQL_MAX_ROWS]], "truncated": len(got) > SQL_MAX_ROWS}


# ------------------------------------------------------------------ admin routes (contract 1.10)
@mcp.custom_route("/admin/reset", methods=["POST"])
async def admin_reset(_):
    with LOCK:
        runtime.reset_erp()
    return JSONResponse({"ok": True})


@mcp.custom_route("/admin/callback", methods=["POST"])
async def admin_callback(request: Request):
    """The vendor master desk records a call-back. Body: {change_id, verified_by, phone, notes}."""
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "body must be JSON"}, status_code=400)
    cid, who = body.get("change_id"), body.get("verified_by")
    if not cid or not who:
        return JSONResponse({"error": "change_id and verified_by are required"}, status_code=400)
    with LOCK:
        con = runtime.erp_connect()
        try:
            r = con.execute("select status from vendor_bank_change_requests where change_id = ?", (cid,)).fetchone()
            if not r:
                return JSONResponse({"error": f"unknown change {cid}"}, status_code=404)
            if r["status"] != "pending":
                return JSONResponse({"error": f"{cid} is {r['status']}; only a pending request can be verified"}, status_code=409)
            con.execute("update vendor_bank_change_requests set status = 'callback_verified', callback_verified_by = ?, callback_verified_at = ?, "
                        "callback_phone = ?, callback_notes = ? where change_id = ?", (who, stamp(), body.get("phone"), body.get("notes"), cid))
            con.commit()
        finally:
            con.close()
    return JSONResponse({"ok": True, "change_id": cid, "status": "callback_verified"})


@mcp.custom_route("/health", methods=["GET"])
async def health(_):
    return JSONResponse({"ok": True, "service": "erp"})


app = mcp.http_app()
