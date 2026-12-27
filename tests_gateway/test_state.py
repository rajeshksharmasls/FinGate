"""Tokens, expiry, durable state and the audit chain."""
import asyncio
import json
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp.server.auth.providers.jwt import JWTVerifier

from arvenza.config import AUDIENCE, ISSUER
from starter.gateway import approvals as ap
from starter.gateway.state import ZERO, Audit, Store


def test_tokens():
    key, other = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    verifier = JWTVerifier(public_key=pub, issuer=ISSUER, audience=AUDIENCE, algorithm="RS256")     # same settings as the gateway's

    def ok(signer=key, **kw):
        t = int(time.time())
        token = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": "a", "client_id": "a", "iat": t, "exp": t + 60} | kw, signer, algorithm="RS256")
        return asyncio.run(verifier.verify_token(token)) is not None

    assert ok()
    assert not ok(signer=other) and not ok(aud="other") and not ok(iss="http://evil.example") and not ok(exp=int(time.time()) - 60)


def test_approval_expires_after_24_hours(monkeypatch):
    a = ap.new_approval("agent", "s", "tool", {}, ap.make_need("release", "r", ["cfo"]), "b", {}, 24)
    monkeypatch.setenv("ARVENZA_NOW", "2026-12-16T08:59:00+00:00")
    assert not ap.refresh_expiry(a)
    monkeypatch.setenv("ARVENZA_NOW", "2026-12-16T09:01:00+00:00")
    assert ap.refresh_expiry(a) and a["status"] == "expired"


def test_state_survives_a_restart(tmp_path):
    s = Store(tmp_path / "s.json")
    s.data["approvals"]["A"] = {"status": "pending"}
    s.data["daily"]["agent"] = {"2026-12-15": 5.0}
    s.save()
    again = Store(tmp_path / "s.json")
    assert again.data["approvals"]["A"]["status"] == "pending" and again.data["daily"]["agent"]["2026-12-15"] == 5.0


def test_audit_chain_detects_tampering(tmp_path):
    p = tmp_path / "a.jsonl"
    first = Audit(p)
    assert first.write({"n": 1})["prev"] == ZERO
    first.write({"n": 2, "who": "Müller"})
    Audit(p).write({"n": 3})                         # a restarted gateway continues the chain
    assert Audit(p).verify() == {"ok": True, "events": 3, "first_bad_line": None}
    lines = p.read_text(encoding="utf-8").splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert not Audit(p).verify()["ok"]
    edited = json.dumps(json.loads(lines[1]) | {"n": 9})
    p.write_text("\n".join([lines[0], edited, lines[2]]) + "\n", encoding="utf-8")
    assert Audit(p).verify()["first_bad_line"] == 2
