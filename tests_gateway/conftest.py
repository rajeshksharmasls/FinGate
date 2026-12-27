"""Unit tests of the gateway's own rules. No network and no running stack: state goes to a temporary runtime folder.

    pytest tests_gateway/

Run separately from tests/ (the contract tests), which read the live stack's runtime folder.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile

if "arvenza.config" in sys.modules:
    raise RuntimeError("run tests_gateway/ on its own: arvenza.config is already bound to the live runtime folder")
os.environ["ARVENZA_RUNTIME"] = tempfile.mkdtemp(prefix="fingate-unit-")
os.environ.pop("ARVENZA_NOW", None)

import pytest  # noqa: E402

from starter.gateway import server  # noqa: E402


class FakeBackends:
    """Answers the gateway's internal lookups from memory."""

    def __init__(self):
        self.invoices: list[dict] = []
        self.runs: dict[str, dict] = {}
        self.changes: dict[str, dict] = {}
        self.screening = {}

    async def call(self, backend, tool, args):
        await asyncio.sleep(0)                      # let other calls in, as a real request would
        if tool == "run_sql":
            cols = ["invoice_id", "vendor_id", "invoice_number", "invoice_date", "currency", "amount", "po_number", "status"]
            return {"columns": cols, "rows": [[r[c] for c in cols] for r in self.invoices]}
        if tool == "get_payment_run":
            return self.runs[args["run_id"]]
        return self.changes[args["change_id"]]

    async def call_many(self, backend, tool, many):
        out = [self.screening.get(a["name"], {"status": "clear"}) for a in many]
        for r in out:
            if isinstance(r, Exception):
                raise r
        return out


class FakeIntegrity:
    bad: dict = {}

    async def check(self, name, force=False):
        return self.bad.get(name)

    async def refresh(self, *a, **k):
        pass

    def status(self, name):
        return self.bad.get(name)


@pytest.fixture
def gw(monkeypatch):
    server.STORE.reset()
    fake, integ = FakeBackends(), FakeIntegrity()
    integ.bad = {}
    monkeypatch.setattr(server, "BACKENDS", fake)
    monkeypatch.setattr(server, "INTEGRITY", integ)
    for lock in ("PROPOSE_LOCK", "INVOICE_LOCK"):
        monkeypatch.setattr(server, lock, asyncio.Lock())
    server.fake, server.integ = fake, integ
    return server


@pytest.fixture
def pre(gw):
    """Run the gateway's checks for one call. Returns the Call when it may proceed; raises Blocked or Held."""
    scopes = " ".join(set(gw.TOOLS.values()))

    def run(tool, args, agent="ap-capture-agent", jti="s1", **claims):
        async def go():
            c = gw.Call(tool, args, {"sub": agent, "jti": jti, "scope": scopes, "token_use": "agent", "exp": 4e9} | claims)
            locks = []
            try:
                await gw.PolicyMiddleware().pre(c, locks)
            finally:
                for lk in locks:
                    lk.release()
            return c
        return asyncio.run(go())
    return run
