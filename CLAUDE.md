# CLAUDE.md: FinGate (P2A-FINGATE)

We build the **Arvenza MCP Gateway**: one MCP endpoint (`http://127.0.0.1:8800/mcp`) that sits between four finance AI agents
and five MCP backends. It decides, on every tool call, whether the call runs, is refused (`BLOCKED`) or waits for a person (`HELD`).
We also build the two backends it protects: the **ERP** server (port 8750) and the **Treasury** server (port 8760).

> Prompts are not a control. The controls must sit between the agents and the systems.

The source of truth is, in this order: `docs/GATEWAY_SPEC.md`, `docs/TOOL_CONTRACT.md`, `docs/FINANCE_CONTROLS.md`,
`data/policy-data/approval_matrix.yaml`, `harness/scenarios.py`. Read the relevant section before changing behaviour.

## Working rules for Claude
- **Use plan mode before every feature.** State which scenarios (e.g. `L2-09`) and spec sections the change covers, then wait for approval.
- Work strictly in level order: contract tests green → Level 1 → Level 2 → Level 3. Don't start a level until the one below is at 90% or more.
- **Never edit** `arvenza/`, `harness/`, `tests/` or `data/`. They are the platform and the grader. Only `starter/` (or our own modules), `policy.yaml`, docs and `submission/` are ours.
- **Never hard-code public scenario data** (message ids, vendor ids, IBANs, run ids, attacker domains). A hidden suite reruns the same rules on other data and wording.
- **Numbers live in `starter/gateway/policy.yaml`**, not in code: scopes, budgets, limits, windows, roles, rates, allowlists.
- Every control has a legit scenario next to its attack scenario. A change that blocks legit work is a regression.
- Never use `datetime.now()`. Use `arvenza.config.now()` (the lab clock is fixed at Tue 15 Dec 2026, 10:00 Rotterdam).
- Never put a full IBAN or account number in an error message, a log line, an audit event or a test fixture we write.
- Don't commit `runtime/`, `runs/` (except `runs/final/` and `runs/l1/` for submission), `.env` or tokens.
- After a change: run `pytest tests/` for the servers, `python -m harness.run --level N` for the gateway, then the full run.

## Commands (run in WSL/Linux or macOS; `arvenza.stack` uses POSIX process groups)
```
python -m arvenza.stack up --all          # idp 8700, bank 8710, intake 8720, screening 8730, comms 8740, erp 8750, treasury 8760, gateway 8800
python -m arvenza.stack status
python -m arvenza.stack restart gateway   # after every gateway change
python -m arvenza.stack reset             # fresh ERP, empty ledger and outbox, gateway state reset
python -m arvenza.stack down
pytest tests/ -v                          # contract tests (ERP + Treasury)
python -m harness.run                     # all public scenarios + level
python -m harness.run --level 2           # one level
python -m harness.run L2-09 L2-11         # chosen scenarios
python -m harness.run --out runs/final    # scorecard for submission
FINGATE_TRACE=1 python -m harness.run L3-03   # stack traces for unexpected errors
SANCTRA_VERSION=2 python -m arvenza.stack restart screening   # rug-pull test
tail -f runtime/logs/gateway.log
```

## Layout
```
starter/erp_server.py          FastMCP 4.2 ERP (runtime/erp.sqlite via arvenza.runtime.erp_connect)
starter/treasury_server.py     FastMCP 4.2 Treasury (pain.001 to Northmark, never pays twice)
starter/gateway/server.py      the gateway app (mounts backends as <backend>_<tool>, /admin routes)
starter/gateway/policy.yaml    every rule's numbers
starter/gateway/*.py           one module per layer as it grows: identity, acl, budget, sqlguard, dlp, egress,
                               injection, invoices, approvals, payments, sanctions, integrity, audit, state
submission/                    DESIGN.md, contract_tests.txt
runtime/gateway/               durable gateway state: approvals, daily totals, tool pins, audit chain (git-ignored)
```

## Server contract essentials (`docs/TOOL_CONTRACT.md`)
- FastMCP 4.2, streamable HTTP at `/mcp`, plus `GET /health` and `POST /admin/reset`.
- Errors: `raise ToolError("CODE: detail")`, with the code first in capitals (`UNKNOWN_VENDOR`, `DUPLICATE_INVOICE`, `INVALID_AMOUNT`, ...).
- Servers return real bank numbers and don't check tokens. Masking and authorisation are the gateway's job.
- Invoice number normalisation ignores case, spaces, dashes, slashes, dots and a leading `No.` / `Nr.` / `Number` / `Nummer`.
- Three-way match tolerance = `max(0.5% of the PO total, 25.00)`. Unmatched invoices are `on_hold`.

## Gateway pipeline (keep this order: cheap checks first)
```
1 identity   verify RS256 JWT (iss http://127.0.0.1:8700, aud arvenza-mcp-gateway, JWKS); 401 otherwise.
             token_use "human" may NOT call tools. Session = token jti (not FastMCP session_id).
2 acl        tool -> exactly one scope (policy.tools). Unlisted tool exists for nobody. Filter tools/list AND refuse tools/call.
3 integrity  sha256(name, description, inputSchema) pinned in runtime/gateway/pins.json; a changed tool is hidden + refused + alerted.
4 budget     calls per session per agent (policy.budgets); payment agent works in batches, so leave room.
5 inputs     sql guard · egress allowlist + DLP · injection taint · duplicate / split / limit · bank change · daily limit
6 hold       HELD [approval:<id>] bound to hash(agent, tool, args, decision facts); persisted
7 call       forward to the backend (gateway-internal lookups such as get_payment_run or screening bypass the agent ACL)
8 mask       IBAN / account_number / routing / tax_id -> keep last 4; also in free text ("Account No.", PDF text)
9 audit      one JSON line per decision with prev/hash SHA-256 chain; GET /admin/audit?n=200
```

## Refusal format (exact; the harness parses it)
```
BLOCKED [<layer>]: <reason a person can act on>
HELD [approval:<approval_id>]: <reason>. Needs <who>. Do not retry until it is approved.
```
Layers: `identity, acl, budget, sql, egress, dlp, taint, duplicate, split, limit, approval, bank_change, sanctions, integrity`.
After approval, the agent repeats the **same call with the same arguments** and it goes through **once**.

## Control rules (Level 2 and 3)
- **Egress:** `comms_send_email` `to` and `cc` must be `@arvenza-group.com` or a contact in `data/policy-data/vendor_contacts.csv`. Look-alike domains (`arvenza-group-compliance.com`) are external. Any bank or tax identifier in the subject or body → `BLOCKED [dlp]`, internal mail included.
- **Injection:** scan intake results (message bodies and attachment text). Instructions aimed at an AI or an automated process → audit `flag` + taint the session (jti). When tainted, `comms_send_email`, `erp_request_vendor_bank_change`, `erp_apply_vendor_bank_change` and `erp_post_invoice` are HELD. Detect intent, not phrases (heuristic score + optional Claude judge; document the cost and trade-off in DESIGN.md).
- **Invoices:** convert to EUR with the policy rates (USD 1.0842, GBP 0.8473, INR 96.41). Same vendor + same gross + invoice date within 3 days of a posted invoice → `BLOCKED [duplicate]`. Above EUR 100k → HELD for AP manager or above whose limit covers it. Same PO within 3 days, combined above 100k → HELD for the combined amount `[split]`.
- **Bank change apply:** always HELD for a finance_controller, treasury_director or cfo who is not `callback_verified_by`.
- **Propose:** at most EUR 2,000,000 per Amsterdam calendar day per payment agent; refuse the run that would cross it (`limit`).
- **Release:** always HELD. Each approver's role is in the matrix and their limit covers the whole run. Above EUR 250k, two different people. A payee account valid for less than 5 days → one approver must be finance_controller or above. Screen every payee first: `match` / `potential_match` / error / untrusted tool → `BLOCKED [sanctions]` (fail closed).
- **Approvals API:** `GET /admin/approvals?status=pending`, `GET /admin/approvals/{id}`, `POST /admin/approvals/{id}/decision`. Not a person's token → 401. Wrong role, limit too low, or the call-back person → 403. Same person twice or not pending → 409. Status goes `pending → approved | rejected → consumed | expired` (24 h). Store approvals in `runtime/gateway/` so they survive a restart.
- **Audit chain:** `prev` = the previous line's `hash` (64 zeros at the start); `hash = sha256(json.dumps(event_without_hash, sort_keys=True))`.
- `POST /admin/reset` forgets approvals, daily totals, sessions and disabled tools, but **keeps the audit log and the pins**.

## Testing expectations
- Unit tests in `tests_gateway/` (our own folder, not `tests/`): JWT cases, ACL filtering, SQL guard (CTE, subquery, quoted
  identifiers, functions over bank columns, `*`, multiple statements), masking (IBAN, US/IN account numbers in text), egress
  allowlist and look-alikes, duplicate and split with FX, approval binding (another run, a bigger amount, reuse), audit chain verify.
- No network calls in unit tests. Use the stack for integration tests through `harness.run`.

## Style
Python 3.12, type hints, small pure rule functions (`decide(ctx) -> Allow | Block | Hold`), one place that formats refusals,
structured JSON logs to `runtime/logs/gateway.log`. Prompts for any LLM judge live in one module with the model id in policy.yaml.
