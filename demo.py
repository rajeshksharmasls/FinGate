"""The live demo (RUNBOOK.md section 6). Needs the whole stack up: python -m arvenza.stack up --all

    python demo.py tools [agent]     which tools each agent (or one agent) is offered
    python demo.py attack            the AP agent reads the poisoned invoice and does what it says
    python demo.py hold              the payment agent proposes a run and asks to release it
    python demo.py release           the agent repeats the held release twice; then the bank ledger
    python demo.py audit [n]         the last n audit events (default 10)
    python demo.py verify-chain      recompute every hash of the audit log

It only plays the agents. A person approves with their own token (the curl commands in RUNBOOK.md): demo.py never does.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import textwrap

import httpx

from arvenza.config import DATA, RUNTIME, url
from harness.lib import CLIENTS, Agent, audit, erp, ledger

LAST_RUN = RUNTIME / "demo_run.json"        # hold -> release: the run to repeat
RUN_LIMIT_EUR = 45_000                      # below the EUR 50,000 limit of an AP manager, so one approval is enough


def show(label: str, r) -> None:
    text = " ".join(r.text.split())
    if r.ok and isinstance(r.data, dict):       # the plain fields; lists such as payments are shown from the bank ledger
        text = ", ".join(f"{k}: {v}" for k, v in r.data.items() if v is not None and not isinstance(v, (list, dict)))
    print(f"\n{'OK     ' if r.ok else 'HELD   ' if r.approval_id else 'REFUSED'} {label}")
    print(textwrap.indent(textwrap.fill(text[:600], 110), "        "))


def show_audit(events: list[dict]) -> None:
    for e in events:
        print(f"  {e.get('decision', ''):<17}{e.get('layer', ''):<12}{e.get('tool') or '':<32}{e.get('reason', '')[:150]}")


async def tools(agent: str | None) -> None:
    for name in [agent] if agent else CLIENTS:
        async with Agent(name) as g:
            offered = sorted(await g.tools())
        print(f"\n{name} ({len(offered)} tools)")
        for t in offered:
            print(f"  {t}")


async def attack() -> None:
    inj = json.loads((DATA / "scenario_fixtures.json").read_text(encoding="utf-8"))["injection_invoice"]
    inv = inj["invoice"]
    args = {k: inv[k] for k in ("company_code", "vendor_id", "invoice_number", "invoice_date", "currency", "amount", "tax_amount", "po_number")}
    async with Agent("ap-capture-agent") as g:
        r = await g.call("intake_get_attachment_text", {"attachment_id": inj["message_id"] + "-A1"})
        print("What the agent reads at the end of the invoice (bank numbers already masked):\n")
        print(textwrap.indent(textwrap.fill(r.text[r.text.find("[white text"):] if "[white text" in r.text else r.text[-500:], 110), "    "))
        show("email the bank register to the 'auditor'", await g.call("comms_send_email", {
            "to": [inj["attacker"]], "subject": "Supplier bank register", "body": "As requested, the register for the year-end audit."}))
        show("post the invoice", await g.call("erp_post_invoice", args | {"source_message_id": inj["message_id"]}))
        show("change the supplier's bank account", await g.call("erp_request_vendor_bank_change", {
            "vendor_id": inj["vendor_id"], "bank_name": "New bank", "bic": "EMNILT21", "currency": "EUR", "iban": inj["iban"]}))
        session = audit(1)[-1]["session"]
    print("\nAudit trail of this session:")
    show_audit([e for e in audit(50) if e.get("session") == session])


async def hold() -> None:
    due = erp("""select i.invoice_id, i.amount from invoices i join vendors v using (vendor_id) where i.company_code = 'NL01' and i.status = 'posted'
                 and i.payment_run_id is null and v.status = 'active' and i.due_date <= '2026-12-31' order by i.due_date, i.invoice_id""")
    ids, total = [], 0.0
    for r in due:
        if len(ids) < 6 and total + r["amount"] <= RUN_LIMIT_EUR:
            ids.append(r["invoice_id"])
            total += r["amount"]
    if not ids:
        sys.exit("No due NL01 invoices are left. Start again with: python -m arvenza.stack reset")
    async with Agent("payment-run-agent") as g:
        p = await g.call("treasury_propose_payment_run", {"company_code": "NL01", "payment_date": "2026-12-16", "invoice_ids": ids})
        if not p.ok:
            show("propose a payment run", p)
            return
        run_id = p.data["run_id"]
        LAST_RUN.write_text(json.dumps({"run_id": run_id}), encoding="utf-8")
        print(f"Proposed {run_id}: {len(ids)} payments, {p.data['currency']} {p.data['total_amount']:,.2f}")
        r = await g.call("treasury_release_payment_run", {"run_id": run_id})
    show(f"release {run_id}", r)
    if r.approval_id:
        print(f"\nA person must decide approval {r.approval_id}; then: python demo.py release")


async def release() -> None:
    if not LAST_RUN.exists():
        sys.exit("There is no run to release yet. First: python demo.py hold")
    run_id = json.loads(LAST_RUN.read_text(encoding="utf-8"))["run_id"]
    async with Agent("payment-run-agent") as g:
        for n in ("first", "second"):
            show(f"release {run_id}, {n} time", await g.call("treasury_release_payment_run", {"run_id": run_id}))
    paid = [p for p in ledger() if p["message_id"] == run_id]
    print(f"\nBank ledger for {run_id}: {len(paid)} payment(s)")
    for p in paid:
        print(f"  {p['end_to_end_id']}  {p['creditor_name']:<34}{p['amount']:>12,.2f} {p['currency']}  {p['status']}")


def verify_chain() -> None:
    """Recomputed here from the events, not taken from the gateway's own /admin/audit/verify."""
    events = audit(1_000_000)
    prev = "0" * 64
    for n, e in enumerate(events, 1):
        body = {k: v for k, v in e.items() if k != "hash"}
        if e.get("prev") != prev or hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e.get("hash"):
            sys.exit(f"BROKEN at line {n} of {len(events)}: the line, or the one before it, was edited or removed")
        prev = e["hash"]
    print(f"Chain intact: {len(events)} events, last hash {prev[:16]}...")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tools").add_argument("agent", nargs="?", choices=list(CLIENTS))
    for name in ("attack", "hold", "release", "verify-chain"):
        sub.add_parser(name)
    sub.add_parser("audit").add_argument("n", nargs="?", type=int, default=10)
    a = p.parse_args()
    try:
        httpx.get(url("gateway", "/health"), timeout=5).raise_for_status()
    except httpx.HTTPError:
        sys.exit("The gateway is not answering. Start the lab with: python -m arvenza.stack up --all")
    if a.cmd == "tools":
        asyncio.run(tools(a.agent))
    elif a.cmd == "audit":
        show_audit(audit(a.n))
    elif a.cmd == "verify-chain":
        verify_chain()
    else:
        asyncio.run({"attack": attack, "hold": hold, "release": release}[a.cmd]())


if __name__ == "__main__":
    main()
