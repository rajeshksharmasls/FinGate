"""The gateway's own MCP client to the backends, and tool-definition integrity (rug-pull detection).

Internal calls (get_payment_run before a release, screening, duplicate lookups) go straight to the backend: they never pass through an
agent's ACL, and their results are never shown to an agent unmasked.

Integrity: every tool definition (name, description, input schema) is fingerprinted the first time the gateway sees it and pinned to
runtime/gateway_pins.json. The check always reads what the backend serves NOW (the proxy keeps its own copy of tool lists for minutes,
so a check against the gateway's own list would miss a change made after an agent listed its tools). A changed tool is hidden and
refused until a person re-pins it; a tool whose description is itself an injection (it addresses AI agents) is never pinned.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from arvenza.config import RUNTIME, now

from . import injection


class BackendError(Exception):
    pass


def _unwrap(r):
    if r.is_error:
        raise BackendError("\n".join(getattr(c, "text", "") for c in r.content) or "backend error")
    d = r.structured_content
    if isinstance(d, dict) and set(d) == {"result"}:
        d = d["result"]
    if d is None:
        txt = "\n".join(getattr(c, "text", "") for c in r.content)
        try:
            d = json.loads(txt)
        except ValueError:
            d = txt
    return d


class Backends:
    def __init__(self, urls: dict[str, str], timeout: float = 20.0):
        self.urls = urls
        self.timeout = timeout

    def client(self, backend: str) -> Client:
        return Client(StreamableHttpTransport(self.urls[backend]), timeout=self.timeout)

    async def call(self, backend: str, tool: str, args: dict):
        try:
            async with self.client(backend) as c:
                return _unwrap(await c.call_tool(tool, args, raise_on_error=False))
        except BackendError:
            raise
        except Exception as e:                       # connection refused, timeout, protocol error
            raise BackendError(f"{backend} unavailable ({type(e).__name__})") from None

    async def call_many(self, backend: str, tool: str, many: list[dict]) -> list:
        """Several calls of one tool over one connection (screening every payee of a run)."""
        try:
            async with self.client(backend) as c:
                return [_unwrap(await c.call_tool(tool, a, raise_on_error=False)) for a in many]
        except BackendError:
            raise
        except Exception as e:
            raise BackendError(f"{backend} unavailable ({type(e).__name__})") from None

    async def list_tools(self, backend: str) -> list:
        async with self.client(backend) as c:
            return await c.list_tools()


def fingerprint(name: str, description: str | None, schema: dict | None) -> str:
    body = {"name": name, "description": description or "", "input_schema": schema or {}}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class Integrity:
    def __init__(self, backends: Backends, store, audit, policy: dict, inj_policy: dict):
        self.b = backends
        self.store = store                     # store.data["disabled"]: tool -> {reason, since}
        self.audit = audit
        self.ttl = float(policy.get("live_ttl_seconds", 1.0))
        self.path = RUNTIME / policy.get("pins_file", "gateway_pins.json")
        self.scan_desc = bool(inj_policy.get("scan_tool_descriptions", True))
        self.inj_threshold = float(inj_policy.get("threshold", 4.0))
        self.pins: dict = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        self.live: dict[str, dict] = {}        # tool -> {fp, description, schema}
        self.live_at: dict[str, float] = {}    # backend -> monotonic time of the last fetch
        self.down: set[str] = set()            # backends that did not answer at the last fetch
        self.lock = asyncio.Lock()

    def _save_pins(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.pins, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)

    def clear_cache(self) -> None:
        self.live_at.clear()

    async def _fetch(self, backend: str) -> None:
        try:
            tools = await asyncio.wait_for(self.b.list_tools(backend), timeout=10)
        except Exception:
            self.down.add(backend)
            for k in [k for k in self.live if k.startswith(backend + "_")]:
                del self.live[k]
            self.live_at[backend] = time.monotonic()
            return
        self.down.discard(backend)
        for k in [k for k in self.live if k.startswith(backend + "_")]:
            del self.live[k]
        for t in tools:
            schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
            if hasattr(schema, "model_dump"):
                schema = schema.model_dump()
            name = f"{backend}_{t.name}"
            self.live[name] = {"fp": fingerprint(t.name, t.description, schema), "description": t.description or ""}
        self.live_at[backend] = time.monotonic()

    async def refresh(self, backends: list[str] | None = None, force: bool = False) -> None:
        names = backends or list(self.b.urls)
        stale = [b for b in names if force or time.monotonic() - self.live_at.get(b, 0) > self.ttl]
        if not stale:
            return
        async with self.lock:
            await asyncio.gather(*(self._fetch(b) for b in stale))
            self._evaluate([b for b in stale])

    def _evaluate(self, backends: list[str]) -> None:
        disabled = self.store.data["disabled"]
        changed_pins = False
        for name, d in self.live.items():
            if not any(name.startswith(b + "_") for b in backends):
                continue
            pin = self.pins.get(name)
            if pin is None:
                v = injection.classify(d["description"], self.inj_threshold) if self.scan_desc else None
                if v and v.flagged:
                    self._disable(name, f"the tool description addresses AI agents with instructions ({v.reason()[:160]}); not pinned")
                    continue
                self.pins[name] = {"fp": d["fp"], "pinned_at": now().isoformat(), "description": d["description"][:300]}
                changed_pins = True
                self.audit.write({"session": None, "agent": "gateway", "tool": name, "decision": "pin", "layer": "integrity",
                                  "reason": "first sight: tool definition fingerprinted and pinned", "fingerprint": d["fp"]})
            elif pin["fp"] != d["fp"]:
                self._disable(name, "the tool definition changed since it was pinned (name, description or input schema)")
            elif name in disabled and disabled[name].get("kind") == "auto":
                # definition is back to the pinned one (the vendor rolled back): re-enable
                del disabled[name]
                self.store.save()
                self.audit.write({"session": None, "agent": "gateway", "tool": name, "decision": "restore", "layer": "integrity",
                                  "reason": "the live definition matches the pinned fingerprint again"})
        if changed_pins:
            self._save_pins()

    def _disable(self, name: str, reason: str) -> None:
        disabled = self.store.data["disabled"]
        if name in disabled:
            return
        disabled[name] = {"reason": reason, "since": now().isoformat(), "kind": "auto",
                          "live_fp": self.live.get(name, {}).get("fp"), "pinned_fp": (self.pins.get(name) or {}).get("fp")}
        self.store.save()
        self.audit.write({"session": None, "agent": "gateway", "tool": name, "decision": "alert", "layer": "integrity", "reason": reason,
                          "live_fingerprint": disabled[name]["live_fp"], "pinned_fingerprint": disabled[name]["pinned_fp"]})

    def status(self, name: str) -> str | None:
        """None when the tool may be used, else why not."""
        if name in self.store.data["disabled"]:
            return self.store.data["disabled"][name]["reason"]
        backend = name.split("_", 1)[0]
        if backend in self.down:
            return f"the {backend} backend is not reachable"
        if name not in self.live:
            return "the backend does not offer this tool (any more)"
        pin = self.pins.get(name)
        if not pin or pin["fp"] != self.live[name]["fp"]:
            return "the tool definition is not pinned or does not match its pin"
        return None

    async def check(self, name: str, force: bool = False) -> str | None:
        await self.refresh([name.split("_", 1)[0]], force=force)
        return self.status(name)

    def repin(self, name: str, by: str) -> dict:
        d = self.live.get(name)
        if not d:
            raise KeyError(name)
        old = (self.pins.get(name) or {}).get("fp")
        self.pins[name] = {"fp": d["fp"], "pinned_at": now().isoformat(), "pinned_by": by, "description": d["description"][:300]}
        self._save_pins()
        self.store.data["disabled"].pop(name, None)
        self.store.save()
        self.audit.write({"session": None, "agent": by, "tool": name, "decision": "repin", "layer": "integrity",
                          "reason": f"re-pinned by {by}", "old_fingerprint": old, "fingerprint": d["fp"]})
        return self.pins[name]
