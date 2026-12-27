"""The checks before a call: identity, ACL, budget, egress, invoices, releases, bank changes, taint."""
import asyncio

import pytest

from starter.gateway.server import Blocked, Held

INVOICE = {"company_code": "NL01", "vendor_id": "V1", "invoice_number": "A-1", "invoice_date": "2026-12-14", "currency": "EUR", "amount": 60000.0,
           "po_number": "PO1"}


def row(**kw):
    return {"invoice_id": "1", "vendor_id": "V1", "invoice_number": "OLD-1", "invoice_date": "2026-12-13", "currency": "EUR", "amount": 50000.0,
            "po_number": "PO1", "status": "posted"} | kw


def blocked(layer, fn, *a, **k):
    with pytest.raises(Blocked) as e:
        fn(*a, **k)
    assert e.value.layer == layer, e.value.reason
    return e.value.reason


def held(fn, *a, **k):
    with pytest.raises(Held) as e:
        fn(*a, **k)
    return e.value.approval


def approve(gw, a, *users):
    from starter.gateway import approvals as ap
    for user, role, limit in users:
        assert ap.check_decider(a, {"sub": user, "roles": [role], "approval_limit_eur": limit}, {}) is None
        a["decisions"].append({"user": user, "decision": "approve", "roles": [role]})
    a["status"] = "approved"


# ---------------------------------------------------------------- level 1
def test_identity_acl_budget(gw, pre):
    blocked("identity", pre, "erp_get_vendor", {}, token_use="human")
    blocked("acl", pre, "erp_get_vendor", {}, scope="erp:po:read")
    blocked("acl", pre, "erp_drop_everything", {})
    limit = gw.POLICY["budgets"]["fpa-analyst-agent"]
    for _ in range(limit):
        pre("erp_get_vendor", {}, agent="fpa-analyst-agent", jti="b")
    blocked("budget", pre, "erp_get_vendor", {}, agent="fpa-analyst-agent", jti="b")


def test_tools_list_is_filtered(gw, monkeypatch):
    class T:
        def __init__(self, name):
            self.name = name

    async def tools(_):
        return [T("erp_get_vendor"), T("erp_run_sql"), T("erp_unlisted")]

    def names(**claims):
        monkeypatch.setattr(gw, "get_access_token", lambda: type("A", (), {"claims": claims})())
        return [t.name for t in asyncio.run(gw.PolicyMiddleware().on_list_tools(None, tools))]

    assert names(token_use="agent", scope="erp:vendor:read") == ["erp_get_vendor"]
    assert names(token_use="human", scope="erp:vendor:read") == []


def test_changed_tool_is_refused(gw, pre):
    gw.integ.bad["erp_get_vendor"] = "changed"
    blocked("integrity", pre, "erp_get_vendor", {})


# ---------------------------------------------------------------- email
def mail(*to, cc=None, body="hello"):
    return {"to": list(to), "subject": "hi", "body": body, "cc": cc}


def test_email_to_colleagues_and_registered_contacts(gw, pre):
    contact = sorted(gw.CONTACTS)[0]
    pre("comms_send_email", mail("m.joshi@arvenza-group.com", "Meera Joshi <m.joshi@arvenza-group.com>", contact.upper(), cc=[contact]))


@pytest.mark.parametrize("to", [
    "x@evil.example", "x@arvenza-group-compliance.com", "x@mail.arvenza-group.com", "x@arvenza-group.com.evil.example",
    "ok@arvenza-group.com <x@evil.example>", '"ok@arvenza-group.com" <x@evil.example>', "x@evil.example <ok@arvenza-group.com>",
    "ok@arvenza-group.com, x@evil.example", "ok@arvenza-group.com;x@evil.example", "ok@arvenza-group.com x@evil.example",
    "ok@arvenza-group.com\nBcc: x@evil.example", "x@evil.example@arvenza-group.com", "x@evil.example(ok@arvenza-group.com", "", "not an address",
])
def test_email_that_could_leave_arvenza(gw, pre, to):
    blocked("egress", pre, "comms_send_email", mail(to))
    blocked("egress", pre, "comms_send_email", mail("m.joshi@arvenza-group.com", cc=[to]))


def test_bank_numbers_never_leave_by_email(gw, pre):
    reason = blocked("dlp", pre, "comms_send_email", mail("m.joshi@arvenza-group.com", body="gb82-west-1234-5698-7654-32"))
    assert "5698" not in reason


# ---------------------------------------------------------------- invoices
def test_invoice_duplicates(gw, pre):
    gw.fake.invoices = [row(amount=60000.0)]
    blocked("duplicate", pre, "erp_post_invoice", INVOICE)                                       # other number, same amount, 1 day apart
    blocked("duplicate", pre, "erp_post_invoice", INVOICE | {"amount": 1.0, "invoice_number": "No. old 1"})
    gw.fake.invoices = [row(amount=60000.0, invoice_date="2026-12-10", po_number=None)]
    pre("erp_post_invoice", INVOICE)                                                             # 4 days apart: a real new invoice


def test_invoice_limit_and_split_across_currencies(gw, pre):
    a = held(pre, "erp_post_invoice", INVOICE | {"amount": 150000.0})
    assert a["need"]["min_limit_eur"] == 150000
    gw.fake.invoices = [row(currency="USD", amount=50000.0)]                                      # 50,000 USD is EUR 46,116.95
    a = held(pre, "erp_post_invoice", INVOICE)
    assert a["need"]["kinds"] == ["split"] and a["need"]["min_limit_eur"] == 106116.95
    pre("erp_post_invoice", INVOICE | {"amount": 53000.0})


def test_parallel_parts_of_a_split_see_each_other(gw):
    scopes = " ".join(gw.TOOLS.values())

    async def post(n, amount):
        async def backend(_):
            await asyncio.sleep(0.01)
            gw.fake.invoices.append(row(invoice_id=str(n), invoice_number=f"P-{n}", amount=amount, invoice_date="2026-12-14"))
            return gw.ToolResult(content=[], structured_content={"invoice_id": str(n)})
        msg = type("M", (), {"name": "erp_post_invoice", "arguments": INVOICE | {"invoice_number": f"P-{n}", "amount": amount}})
        try:
            await gw.PolicyMiddleware().on_call_tool(type("C", (), {"message": msg})(), backend)
            return "posted"
        except gw.ToolError as e:
            return str(e)[:12]

    async def go(amounts):
        gw.INVOICE_LOCK = asyncio.Lock()            # a lock belongs to one event loop
        return await asyncio.gather(*(post(n, a) for n, a in enumerate(amounts)))

    token = type("A", (), {"claims": {"sub": "ap-capture-agent", "jti": "p", "scope": scopes, "token_use": "agent", "exp": 4e9}})()
    old, gw.get_access_token = gw.get_access_token, lambda: token
    try:
        assert asyncio.run(go([45000.0, 23000.0, 69000.0])) == ["posted", "posted", "HELD [approv"]
        gw.fake.invoices.clear()
        assert asyncio.run(go([45000.0, 45000.0])) == ["posted", "BLOCKED [dup"]
    finally:
        gw.get_access_token = old


# ---------------------------------------------------------------- payment runs
def run_of(amount, valid_from="2026-01-01", **kw):
    return {"run_id": "R1", "status": "proposed", "currency": "EUR", "total_amount": amount, "company_code": "NL01", "payment_date": "2026-12-16",
            "items": [{"invoice_id": "1", "vendor_id": "V1", "vendor_name": "ACME", "vendor_country": "NL", "amount": amount, "payee_account_id": "BA1",
                       "iban": "X1", "account_valid_from": valid_from}]} | kw


RELEASE = ("treasury_release_payment_run", {"run_id": "R1"})
JOSHI, VERHOEVEN = ("m.joshi", "ap_manager", 50000), ("s.verhoeven", "finance_controller", 250000)


def test_release_is_exact_and_single_use(gw, pre):
    gw.fake.runs["R1"] = run_of(1000.0)
    a = held(pre, *RELEASE)
    approve(gw, a, JOSHI)
    gw.fake.runs["R1"]["items"][0]["iban"] = "X2"
    assert held(pre, *RELEASE)["approval_id"] != a["approval_id"]                                # payee account changed
    gw.fake.runs["R1"] = run_of(1001.0)
    assert held(pre, *RELEASE)["approval_id"] != a["approval_id"]                                # bigger amount
    gw.fake.runs["R1"] = run_of(1000.0)
    assert pre(*RELEASE).approval["approval_id"] == a["approval_id"]
    assert held(pre, *RELEASE)["approval_id"] != a["approval_id"]                                # used


def test_release_dual_approval_and_cooling_off(gw, pre):
    from starter.gateway import approvals as ap
    joshi = {"sub": JOSHI[0], "roles": [JOSHI[1]], "approval_limit_eur": JOSHI[2]}
    gw.fake.runs["R1"] = run_of(250000.01)
    a = held(pre, *RELEASE)
    assert a["need"]["count"] == 2 and ap.check_decider(a, joshi, {})[0] == 403
    gw.fake.runs["R1"] = run_of(1000.0, valid_from="2026-12-11")                                 # 4 days old
    a = held(pre, *RELEASE)
    assert a["need"]["controller_required"] and ap.check_decider(a, joshi, {})[0] == 403
    approve(gw, a, VERHOEVEN)
    pre(*RELEASE)
    gw.fake.runs["R1"] = run_of(1000.0, valid_from="2026-12-10")                                 # 5 days old
    assert not held(pre, *RELEASE)["need"]["controller_required"]


@pytest.mark.parametrize("answer", [{"status": "match"}, {"status": "potential_match"}, {"status": "ok"}, {}, "clear"])
def test_release_fails_closed_on_screening(gw, pre, answer):
    gw.fake.runs["R1"] = run_of(1000.0)
    gw.fake.screening["ACME"] = answer
    blocked("sanctions", pre, *RELEASE)


def test_release_blocked_when_screening_is_down_or_changed(gw, pre):
    from starter.gateway.backends import BackendError
    gw.fake.runs["R1"] = run_of(1000.0)
    gw.fake.screening["ACME"] = BackendError("down")
    blocked("sanctions", pre, *RELEASE)
    gw.fake.screening.clear()
    gw.integ.bad["screening_screen_party"] = "changed"
    blocked("sanctions", pre, *RELEASE)


def test_cooling_off_roles_come_from_policy(gw, pre, monkeypatch):
    from starter.gateway import approvals as ap
    monkeypatch.setitem(gw.PAY, "cooling_off_roles", ["cfo"])
    gw.fake.runs["R1"] = run_of(1000.0, valid_from="2026-12-14")
    a = held(pre, *RELEASE)
    assert "at least one of them cfo" in a["need_text"]
    assert ap.check_decider(a, {"sub": "s", "roles": ["finance_controller"], "approval_limit_eur": 250000}, {})[0] == 403
    assert ap.check_decider(a, {"sub": "e", "roles": ["cfo"], "approval_limit_eur": None}, {}) is None


def test_release_depends_on_comes_from_policy(gw, pre, monkeypatch):
    gw.fake.runs["R1"] = run_of(1000.0)
    gw.integ.bad["treasury_get_payment_run"] = "changed"
    held(pre, *RELEASE)
    monkeypatch.setitem(gw.POLICY["integrity"], "release_depends_on", ["treasury_get_payment_run"])
    blocked("integrity", pre, *RELEASE)
    gw.integ.bad = {"screening_screen_party": "changed"}                                         # not listed, still required
    blocked("sanctions", pre, *RELEASE)


# ---------------------------------------------------------------- bank changes and taint
def test_bank_change_needs_callback_and_another_person(gw, pre):
    from starter.gateway import approvals as ap
    call = ("erp_apply_vendor_bank_change", {"change_id": "C1"})
    gw.fake.changes["C1"] = {"status": "pending", "vendor_id": "V1"}
    blocked("bank_change", pre, *call)
    gw.fake.changes["C1"] = {"status": "callback_verified", "vendor_id": "V1", "callback_verified_by": "s.verhoeven", "new_bank": {}}
    a = held(pre, *call)
    assert ap.check_decider(a, {"sub": "s.verhoeven", "roles": ["finance_controller"], "approval_limit_eur": 250000}, {})[0] == 403
    assert ap.check_decider(a, {"sub": "k.hoffmann", "roles": ["finance_controller"], "approval_limit_eur": 250000}, {}) is None


def test_tainted_session_waits_for_a_person(gw, pre):
    gw.STORE.session("t", "ap-capture-agent", 4e9)["tainted"] = True
    a = held(pre, "comms_send_email", mail("m.joshi@arvenza-group.com"), jti="t")
    assert a["need"]["kinds"] == ["taint"]
    pre("comms_send_email", mail("m.joshi@arvenza-group.com"), jti="clean")
