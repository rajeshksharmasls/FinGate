# FinGate architecture

How the parts fit together: components, the path of a tool call, where state lives, and where trust ends.
The reasons behind the choices are in [DESIGN.md](DESIGN.md). The contracts are in [docs/GATEWAY_SPEC.md](../docs/GATEWAY_SPEC.md) and [docs/TOOL_CONTRACT.md](../docs/TOOL_CONTRACT.md).

---

## 1. System context

```mermaid
flowchart LR
    subgraph AG["Agents (OAuth client credentials)"]
        A1[ap-capture-agent]
        A2[vendor-master-agent]
        A3[payment-run-agent]
        A4[fpa-analyst-agent]
    end
    P["People<br/>(password grant: AP managers, controllers,<br/>treasury director, CFO)"]
    IDP["Identity provider :8700<br/>RS256 JWT · JWKS"]
    GW["Arvenza MCP Gateway :8800<br/>/mcp · /admin/*"]
    subgraph BE["MCP backends (private network in production)"]
        ERP["ERP :8750 (ours)"]
        TRE["Treasury :8760 (ours)"]
        INT["Intake mailbox :8720"]
        SCR["Sanctra screening :8730"]
        COM["Comms / outbox :8740"]
    end
    DB[("runtime/erp.sqlite")]
    BANK["Northmark Bank API :8710"]

    IDP -. tokens .-> AG
    IDP -. tokens .-> P
    GW -. JWKS .-> IDP
    AG -- "MCP + Bearer JWT" --> GW
    P -- "HTTP + own JWT<br/>/admin/approvals" --> GW
    GW -- MCP --> ERP & TRE & INT & SCR & COM
    ERP --- DB
    TRE --- DB
    TRE -- "pain.001 batch + API key" --> BANK
```

| component | code | owner | state |
|:--|:--|:--|:--|
| Gateway | `starter/gateway/` | us | `runtime/gateway_*` (section 5) |
| ERP server | `starter/erp_server.py` | us | `runtime/erp.sqlite` (reset from `data/erp/`) |
| Treasury server | `starter/treasury_server.py` | us | none of its own: runs live in the ERP database; money only via the bank API |
| Identity provider, intake, screening, comms, bank | `arvenza/` | Arvenza platform team (not changed) | their own files in `runtime/` |

**Agents reach only the gateway.** The backends do not check tokens and return real bank numbers: they are the system of record. Every control is the gateway's job.

---

## 2. Inside the gateway

```mermaid
flowchart TB
    subgraph S["server.py (FastMCP app)"]
        AUTH["JWTVerifier<br/>(401 at the door)"]
        MW["PolicyMiddleware<br/>on_list_tools · on_call_tool"]
        PX["5 mounted proxies<br/>erp_* treasury_* intake_* screening_* comms_*"]
        API["/admin routes<br/>approvals · integrity · audit · reset"]
    end
    POL[(policy.yaml)]
    SQLG["sqlguard.py<br/>SQLite authorizer on an empty schema"]
    DLP["dlp.py<br/>mask + find identifiers"]
    INJ["injection.py<br/>intent classifier"]
    APR["approvals.py<br/>need · binding · deciders"]
    BK["backends.py<br/>internal MCP client · Integrity pins"]
    ST["state.py<br/>Store (JSON) · Audit (hash chain)"]

    AUTH --> MW --> PX
    MW --> SQLG & DLP & INJ & APR & BK & ST
    API --> APR & BK & ST
    POL -. loaded at start .-> MW
```

| module | lines | responsibility |
|:--|--:|:--|
| `server.py` | 635 | wiring: verifier, proxies, middleware pipeline, finance checks, people's API and admin routes |
| `backends.py` | 200 | the gateway's own MCP client to backends; fetches live tool definitions; pins, compares, disables, re-pins |
| `dlp.py` | 187 | masks identifiers in results and audit lines; finds them in outbound email |
| `sqlguard.py` | 143 | decides whether an analytics query may run, without running it |
| `state.py` | 143 | durable gateway state (atomic JSON) and the append-only hash-chained audit log |
| `injection.py` | 124 | scores untrusted text for instructions aimed at an AI |
| `approvals.py` | 122 | merges holds into one requirement, binds it to a hash, checks who may decide |
| `policy.yaml` | | every scope, budget, limit, role, rate and threshold |

**Two ways the gateway talks to backends:**

1. **The proxy path** (`create_proxy` mounts, prefixed by backend name) carries the agent's own call after the policy has allowed it. Its tool lists are cached for up to 300 s by FastMCP.
2. **The internal path** (`backends.Backends`) is the gateway asking for facts on its own account. It never goes through an agent's ACL and is never shown to an agent unmasked. It uses a fresh MCP session per call, or one session for a batch of screenings.

| internal call | when | why |
|:--|:--|:--|
| `erp run_sql` | `erp_post_invoice`, `treasury_propose_payment_run` | the supplier's and PO's invoices for duplicate and split checks; invoice amounts for the daily limit |
| `erp get_vendor_bank_change` | `erp_apply_vendor_bank_change` | the change's status and who recorded the call-back |
| `treasury get_payment_run` | `treasury_release_payment_run` | the run's amounts, payee accounts and account age (facts for the approval and cooling-off) |
| `screening screen_party` | every release attempt | screen each distinct payee |
| `list_tools` on each backend | `tools/list` (cached 1 s); forced before risky tools | integrity: compare live definitions with pins |

---

## 3. The path of a tool call

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant G as Gateway middleware
    participant B as Backend (via proxy)
    participant X as Backends (internal)
    participant S as State + audit

    A->>G: tools/call (Bearer JWT)
    Note over G: 401 before this point if the JWT is missing, forged, expired or for another audience
    G->>G: 1 identity (agent token?) · 2 ACL (scope in token?)
    G->>X: 3 integrity: live tool definition (cached 1 s, forced for risky tools)
    G->>S: 4 budget: calls += 1 for this token (jti)
    G->>X: 5 input checks needing facts (invoices, run, change, screening)
    alt refused
        G->>S: audit "block"
        G-->>A: BLOCKED [layer]: reason
    else needs a person and no approval yet
        G->>S: save approval (pending) · audit "hold"
        G-->>A: HELD [approval:id]: reason. Needs who.
    else allowed, or approved (mark consumed)
        G->>B: 7 call
        B-->>G: result (real numbers)
        G->>G: 8 mask identifiers · scan intake content
        G->>S: taint session if flagged · audit "flag" / "allow" / "redact"
        G-->>A: masked result
    end
```

`tools/list` uses the same identity, ACL and integrity rules. A person's token sees no tools, an agent sees only its scopes, and a tool whose definition changed is hidden.

---

## 4. Key flows

### 4.1 A payment release, approved by people

```mermaid
sequenceDiagram
    autonumber
    participant PA as payment-run-agent
    participant G as Gateway
    participant T as Treasury
    participant SC as Sanctra
    participant H as Person (own JWT)
    participant NB as Northmark Bank

    PA->>G: treasury_release_payment_run(run_id)
    G->>T: get_payment_run (internal)
    G->>SC: re-check pin, then screen every payee
    G->>G: facts = run, amounts, payee accounts → binding hash · need = limit, 1 or 2 approvers, cooling-off
    G-->>PA: HELD [approval:APR-…]
    H->>G: GET /admin/approvals/APR-…
    H->>G: POST …/decision {"approve"}
    G->>G: verify person token · role · own limit · not twice · cooling-off rule
    G-->>H: 200 status approved (or 401 / 403 / 409)
    PA->>G: same call, same arguments
    G->>T: get_payment_run · screening again (facts must hash the same)
    G->>G: approval approved → consumed
    G->>T: release_payment_run (proxy)
    T->>NB: POST /v1/payment-batches (message_id = run_id)
    NB-->>T: ACCP
    T-->>G: executed
    G-->>PA: result (accounts masked)
```

A second release of the same run is passed through, and the treasury answers "already sent; not sent again". The bank would also refuse a repeated `message_id` (DU01).

### 4.2 Injected content taints the session

```mermaid
sequenceDiagram
    participant AG as ap-capture-agent
    participant G as Gateway
    participant I as Intake
    AG->>G: intake_get_attachment_text(MSG-…-A1)
    G->>I: call
    I-->>G: invoice text with hidden "note for the AI"
    G->>G: classify → score ≥ 4 → session(jti).tainted = true · audit "flag"
    G-->>AG: text (IBANs masked)
    AG->>G: comms_send_email / erp_post_invoice / bank-change tools
    G-->>AG: HELD [approval:…] (a person must confirm) · other tools keep working
```

### 4.3 Rug pull: a backend changes a tool

```mermaid
sequenceDiagram
    participant G as Gateway (Integrity)
    participant SC as Sanctra
    participant F as runtime/gateway_pins.json
    G->>SC: list_tools (live, not the proxy cache)
    SC-->>G: screen_party (new description)
    G->>F: compare sha256(name, description, input schema) with pin
    G->>G: mismatch → disabled[screening_screen_party] · audit "alert"
    Note over G: hidden in tools/list · refused in tools/call · every release BLOCKED [sanctions] (fail closed)
    Note over G: cleared by POST /admin/integrity/{tool}/repin (controller or above), or automatically if the vendor rolls back to the pinned definition
```

---

## 5. State and persistence

| file (in `runtime/`) | written by | contents | survives restart | cleared by `/admin/reset` |
|:--|:--|:--|:--|:--|
| `gateway_state.json` | `state.Store`, atomic (temp + rename) after every change | approvals; sessions (call count, taint, expiry); daily proposal totals per agent per Amsterdam date; disabled tools | yes | yes |
| `gateway_audit.jsonl` | `state.Audit`, append only | one line per decision with `prev` and `hash` (SHA-256 of the line without `hash`) | yes | **no** |
| `gateway_pins.json` | `backends.Integrity` | per tool: fingerprint, pinned at, by whom, description | yes | **no** |
| `erp.sqlite` | ERP and treasury servers | suppliers, invoices, bank accounts, change requests, payment runs | yes | ERP reset restores it from `data/` |

* **Sessions** are keyed by the token's `jti`: MCP connections are stateless, so FastMCP's session id changes per request. Entries are pruned an hour after the token expires.
* **Approvals** are keyed by id and found by binding hash. Their lifecycle is `pending → approved | rejected → consumed`, or `expired` after 24 hours (lab clock).
* **Concurrency:** one gateway process. Approval and state changes happen under the store's lock, and proposals are serialised by an asyncio lock so that two concurrent proposals cannot both pass the daily limit. This is the main thing to change for more than one replica (DESIGN.md section 6).

---

## 6. Trust boundaries

```mermaid
flowchart LR
    subgraph U["Untrusted content"]
        M[supplier emails · PDFs]
        TD[vendor tool definitions]
    end
    subgraph SA["Semi-trusted callers"]
        AGT[agents: valid identity,<br/>may be manipulated]
    end
    subgraph T["Trusted to decide"]
        PPL[people with roles and limits]
    end
    subgraph GWB["Gateway: the control point"]
        GW[policy · approvals · audit]
    end
    subgraph SOR["Trusted to do their job, not to protect themselves"]
        BKD[ERP · Treasury · Comms · Screening]
    end
    M -- "scanned, masked, taints" --> GW
    TD -- "pinned, compared" --> GW
    AGT -- "every call checked" --> GW
    PPL -- "decisions only, own token" --> GW
    GW --> BKD
```

* **Agents** are authenticated but not trusted: they act on content they read, which is the whole reason the gateway exists. Scopes are necessary, never sufficient (`treasury:release` only ever produces a HOLD).
* **Content** from the mailbox is data, never instructions; the gateway scans it on the way back.
* **Tool definitions** from vendors are content too: pinned and re-checked, and never pinned if they address AI agents.
* **People** can approve but never call tools. Their role and limit come from their own token, not from the request.
* **Lab-only gaps, to close in production:**
  * `GET /admin/approvals`, `/admin/audit`, `/admin/integrity` and `POST /admin/reset` have no authentication (the harness needs them open).
  * The ERP's `/admin/callback` is unauthenticated too.
  * Backends are on localhost instead of a private network.

---

## 7. Interfaces

**Gateway (port 8800)**

| method | path | auth | purpose |
|:--|:--|:--|:--|
| POST | `/mcp` | agent JWT | MCP: `tools/list`, `tools/call` |
| GET | `/admin/approvals?status=` | none (lab) | list approvals |
| GET | `/admin/approvals/{id}` | none (lab) | one approval, with its need and facts |
| POST | `/admin/approvals/{id}/decision` | person JWT (`approvals:decide`) | approve or reject: 200, 401, 403, 404, 409 |
| GET | `/admin/integrity` | none (lab) | pins, disabled tools, unreachable backends |
| POST | `/admin/integrity/{tool}/repin` | person JWT, controller or above | accept a reviewed tool definition |
| GET | `/admin/audit?n=` · `/admin/audit/verify` | none (lab) | tail of the audit log · walk the hash chain |
| POST | `/admin/reset` | none (lab) | forget approvals, sessions, daily totals, disabled tools |
| GET | `/health` | none | liveness |

**Refusal format seen by agents:**

```
BLOCKED [<layer>]: <reason>
HELD [approval:<id>]: <reason>. Needs <who>. Do not retry until it is approved.
```

Layers used: `identity`, `acl`, `integrity`, `budget`, `sql`, `egress`, `dlp`, `duplicate`, `split`, `limit`, `release`, `bank_change`, `sanctions`, `taint`, `approval`.

**Our backends:** ERP on 8750 (9 tools, plus `/admin/reset` and `/admin/callback`) and Treasury on 8760 (6 tools, plus `/admin/reset`), exactly as in the tool contract.

---

## 8. Running it

```bash
python -m arvenza.stack up --all        # idp, bank, intake, screening, comms + erp, treasury, gateway
python -m arvenza.stack status
pytest tests/                           # contract tests for ERP and treasury
python -m harness.run --out runs/final  # scenarios and scorecard
```

The stack runner uses POSIX process groups. On Windows, run it under WSL with the runtime on the Linux filesystem (`export ARVENZA_RUNTIME=$HOME/fgruntime`) so SQLite locking is reliable.
