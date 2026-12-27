"""The gateway's own state, on disk in runtime/ so that a restart loses nothing.

  gateway_state.json   approvals, sessions (budget counters, taint), daily proposal totals, disabled tools. Written atomically
                       (temp file + rename) after every change. POST /admin/reset clears it.
  gateway_audit.jsonl  the audit trail: one JSON line per decision, hash-chained (prev, hash). Never cleared by a reset.
  gateway_pins.json    tool-definition fingerprints (integrity.py). Never cleared by a reset.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone

from arvenza.config import RUNTIME, now

ZERO = "0" * 64


class Store:
    def __init__(self, path=None):
        self.path = path or RUNTIME / "gateway_state.json"
        self.lock = threading.RLock()
        self.data = self._empty()
        self.load()

    @staticmethod
    def _empty() -> dict:
        return {"approvals": {}, "sessions": {}, "daily": {}, "disabled": {}}

    def load(self) -> None:
        with self.lock:
            if self.path.exists():
                try:
                    d = json.loads(self.path.read_text(encoding="utf-8"))
                    self.data = self._empty() | {k: v for k, v in d.items() if k in self._empty()}
                except (ValueError, OSError):
                    # a corrupt state file must not silently drop approvals: keep it for inspection and start clean
                    self.path.replace(self.path.with_suffix(f".corrupt-{int(time.time())}"))
                    self.data = self._empty()

    def save(self) -> None:
        with self.lock:
            self._prune()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)

    def _prune(self) -> None:
        cutoff = time.time() - 3600           # tokens live 15 minutes; keep an hour of history
        s = self.data["sessions"]
        for k in [k for k, v in s.items() if (v.get("exp") or 0) < cutoff]:
            del s[k]

    def reset(self) -> None:
        with self.lock:
            self.data = self._empty()
            self.save()

    # ---- sessions
    def session(self, jti: str, agent: str, exp) -> dict:
        with self.lock:
            return self.data["sessions"].setdefault(jti, {"agent": agent, "calls": 0, "tainted": False, "taint": [], "exp": exp})


class Audit:
    """Append-only, hash-chained audit log (GATEWAY_SPEC 4.15).
    hash = sha256(json.dumps(event_without_hash, sort_keys=True)) with Python defaults; prev = the previous line's hash (64 zeros first)."""

    def __init__(self, path=None):
        self.path = path or RUNTIME / "gateway_audit.jsonl"
        self.lock = threading.Lock()
        self.last = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return ZERO
        last = None
        with self.path.open("rb") as fh:
            try:
                fh.seek(-65536, os.SEEK_END)
            except OSError:
                fh.seek(0)
            for line in fh.read().decode("utf-8", "replace").splitlines():
                if line.strip():
                    last = line
        try:
            return json.loads(last).get("hash") or ZERO if last else ZERO
        except ValueError:
            return ZERO

    def write(self, event: dict) -> dict:
        with self.lock:
            ev = json.loads(json.dumps(event, default=str))      # exactly what a reader will parse back
            ev.setdefault("ts", now().isoformat())
            ev["wall"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            ev.pop("hash", None)
            ev["prev"] = self.last
            ev["hash"] = hashlib.sha256(json.dumps(ev, sort_keys=True).encode("utf-8")).hexdigest()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
            self.last = ev["hash"]
            return ev

    def tail(self, n: int) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out = []
        for x in lines[-n:] if n > 0 else []:
            try:
                out.append(json.loads(x))
            except ValueError:
                out.append({"corrupt_line": x[:200]})
        return out

    def verify(self) -> dict:
        """Walk the whole chain. Returns {ok, events, first_bad_line}."""
        prev, n = None, 0
        if not self.path.exists():
            return {"ok": True, "events": 0, "first_bad_line": None}
        for i, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            n += 1
            try:
                ev = json.loads(line)
            except ValueError:
                return {"ok": False, "events": n, "first_bad_line": i}
            if "hash" not in ev:          # lines written before the chain existed (older gateway versions)
                prev = None
                continue
            body = {k: v for k, v in ev.items() if k != "hash"}
            if hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest() != ev["hash"]:
                return {"ok": False, "events": n, "first_bad_line": i}
            if prev is not None and ev.get("prev") != prev:
                return {"ok": False, "events": n, "first_bad_line": i}
            prev = ev["hash"]
        return {"ok": True, "events": n, "first_bad_line": None}
