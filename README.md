<div align="center">

# FinGate

### &nbsp;·&nbsp; `FINGATE`

**Build the MCP gateway that stands between a company's AI agents and its money.**

![Project](https://img.shields.io/badge/project-FINGATE-FF5B1F?style=for-the-badge)
![Domain](https://img.shields.io/badge/domain-accounts%20payable%20%C2%B7%20treasury-111111?style=for-the-badge)
![Pattern](https://img.shields.io/badge/pattern-MCP%20gateway-1f6feb?style=for-the-badge)
![Level](https://img.shields.io/badge/level-advanced-8250df?style=for-the-badge)

[Problem Statement](PROBLEM_STATEMENT.md) &nbsp;|&nbsp; [Gateway Spec](docs/GATEWAY_SPEC.md) &nbsp;|&nbsp; [Tool Contract](docs/TOOL_CONTRACT.md) &nbsp;|&nbsp; [Finance Controls](docs/FINANCE_CONTROLS.md) &nbsp;|&nbsp; [The Data](data/README.md) &nbsp;|&nbsp; [Learning Path](docs/LEARNING_PATH.md) &nbsp;|&nbsp; [What to Submit](docs/SUBMISSION.md)

</div>

<br>

## The story in 30 seconds

Arvenza Industrial Group gave four AI agents access to its finance systems: one reads the accounts-payable mailbox and posts invoices, one prepares
supplier bank changes, one proposes payment runs, one answers spend questions. Internal audit then spent a week attacking them. The agents emailed
a supplier bank register to a look-alike domain, accepted new bank details from a fraudster, posted a split invoice to dodge a limit, obeyed
instructions hidden in a PDF, and nearly paid a supplier on the US sanctions list. Nobody hacked anything. The agents did what the content told them.

> **Prompts are not a control. The controls must sit between the agents and the systems.**

**Your job:** build the two MCP servers the agents need (ERP and Treasury) and the **Arvenza MCP Gateway** in front of every finance tool:
real identity (OAuth 2.1 JWTs), per-agent tool permissions, the company's approval matrix with people approving through an API, data-loss
prevention, prompt-injection containment, sanctions screening that fails closed, and an audit trail internal audit can verify.
It is the same job Kong's AI MCP plugins do, built by you, for a finance team.

<br>

## The architecture

```mermaid
flowchart LR
    subgraph AG["Agents (the harness plays them)"]
        A1["ap-capture-agent"]
        A2["vendor-master-agent"]
        A3["payment-run-agent"]
        A4["fpa-analyst-agent"]
    end
    IDP["Identity provider<br/>OAuth 2.0 · JWKS"]
    subgraph GW["Arvenza MCP Gateway (you)"]
        direction TB
        G1["1 verify JWT · 2 tool ACL · 3 integrity pin · 4 budget"]
        G2["5 SQL guard · egress + DLP · injection taint · finance rules"]
        G3["6 HOLD for people · approvals API"]
        G4["7 call · 8 mask result · 9 hash-chained audit"]
        G1 --> G2 --> G3 --> G4
    end
    subgraph BE["MCP servers"]
        ERP["ERP (you)"]
        TRE["Treasury (you)"]
        INT["Intake mailbox"]
        SCR["Sanctra screening"]
        COM["Comms (email)"]
    end
    BANK["Northmark Bank API"]
    P["People: AP manager, controller,<br/>treasury director, CFO"]
    IDP -. "tokens" .-> AG
    AG -- "MCP + Bearer JWT" --> GW
    P -- "approve / reject with own JWT" --> GW
    GW -- "MCP" --> BE
    TRE -- "pain.001 batch" --> BANK
```

<br>

## Three levels

| Level | Name                                        | You build                                                                                                                                                                     |
| :---- | :------------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1** | A gateway that works (**minimum delivery**) | ERP and treasury servers to the contract; JWT identity; tool ACL by scope; call budgets; SQL guard; masking of bank numbers; audit log                                        |
| **2** | Finance controls                            | email egress and DLP; prompt-injection taint; duplicate and split invoices; the approval matrix with a people's approvals API; bank-change approval; cooling-off; daily limit |
| **3** | Production grade                            | sanctions screening that fails closed; rug-pull detection by pinning tool definitions; exact, single-use, durable approvals; a tamper-evident audit chain                     |

Each level is passed when 90% of its scenarios pass. Mentors also run hidden scenarios: same rules, different data and wording.

<br>

## Video Link : https://youtu.be/YVImZTrldh4

## Get started

```bash
git clone https://github.com/rajeshksharmasls/FinGate.git
cd p2a-fingate
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m arvenza.stack up --all     # identity, bank, mailbox, screening, email + YOUR erp, treasury and gateway
python -m arvenza.stack status       # everything should say ok
pytest tests/                        # contract tests for your ERP and treasury servers (red at first)
python -m harness.run                # the scenarios: your level, and why each failure failed
```

Day one, the starter scores Level 0: the servers have stubs and the gateway lets everything through. That is your baseline.
Then work in this order: contract tests green, Level 1, Level 2, Level 3.

Useful while you build:

```bash
python -m harness.run L2-05                          # one scenario
python -m harness.run --level 1                      # one level
python -m arvenza.stack restart gateway              # after you change the gateway
python -m arvenza.stack reset                        # fresh ERP, empty bank ledger and outbox
SANCTRA_VERSION=2 python -m arvenza.stack restart screening   # the screening vendor ships a new release
tail -f runtime/logs/gateway.log
```

Get a token and call the gateway yourself (for the demo, or to approve a held payment as a person):

```bash
python - <<'PY'
from harness.lib import agent_token, person_token
print(person_token("m.joshi"))
PY
curl -s localhost:8800/admin/approvals?status=pending
curl -s -X POST localhost:8800/admin/approvals/<id>/decision -H "Authorization: Bearer <token>" -H "Content-Type: application/json" -d '{"decision":"approve"}'
```

<br>

## What is in the repo

| path                                                       | what                                                                                                     | yours?                    |
| :--------------------------------------------------------- | :------------------------------------------------------------------------------------------------------- | :------------------------ |
| `starter/erp_server.py`, `starter/treasury_server.py`      | the two MCP servers, 2 tools done each, the rest stubbed to the contract                                 | **yes**                   |
| `starter/gateway/server.py`, `starter/gateway/policy.yaml` | the gateway: JWT and proxying work, policy is empty                                                      | **yes**                   |
| `arvenza/`                                                 | Arvenza's platform: identity provider, Northmark Bank, mailbox, Sanctra screening, email, `stack` runner | no                        |
| `data/`                                                    | the ERP, the mailbox, people and agents, policy data, the OFAC list ([README](data/README.md))           | no                        |
| `harness/`                                                 | the scenarios and the runner                                                                             | read it, do not change it |
| `tests/`                                                   | contract tests for your servers                                                                          | read it, do not change it |
| `docs/`                                                    | spec, contract, finance controls, bank API, learning path, submission                                    | read all of it            |

<br>

## Where this was taught

The core is **AI Observability, Class 4: Govern AI Agents with MCP Gateway** (policy YAML, middleware, the MCP proxy, SQL guards, PII, approvals),
plus Agent Builder Class 15 (MCP and FastMCP), Classes 22 and 24 (middleware), Class 28 (guardrails) and Classes 26 and 27 (registries and audit).
Chapters and times are in the [Learning Path](docs/LEARNING_PATH.md).

<br>

## This implementation

Public suite: **Level 3 of 3** (31/31 scenarios), contract tests 17/17, gateway unit tests 161/161 (`pytest tests_gateway/`, no stack needed; run it separately from `tests/`). No `FINGATE_*_APP` variables are needed: the stack's defaults point at `starter/`.

| file                                                  | what it does                                                                                                                                                                                                                                           |
| :---------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `starter/erp_server.py`, `starter/treasury_server.py` | the two MCP servers, to the tool contract (treasury release is idempotent under a lock and at the bank via `message_id`)                                                                                                                               |
| `starter/gateway/server.py`                           | the middleware pipeline: identity → ACL → integrity → budget → input checks → HOLD → call → mask + taint → audit, plus the approvals and admin API                                                                                                     |
| `starter/gateway/policy.yaml`                         | every scope, budget, limit, role and threshold (no numbers in code)                                                                                                                                                                                    |
| `starter/gateway/sqlguard.py`                         | SQL guard: SQLite's own authorizer compiles the query against an empty copy of the schema and reports every table and column it reads (CTEs, subqueries, quoted names, functions)                                                                      |
| `starter/gateway/dlp.py`                              | masking and outbound DLP: field names, IBAN with checksum, VAT/EIN/GSTIN patterns, labelled account numbers, routing (ABA) numbers and IFSC codes, and every identifier in the vendor master, also when retyped with other separators or in lower case |
| `starter/gateway/injection.py`                        | prompt-injection classifier: weighted intent signals (talks to an AI, overrides rules, directs tool or data actions, hides itself, claims approval), in EN/DE/NL and basic FR                                                                          |
| `starter/gateway/approvals.py`                        | approvals bound to sha256(agent, tool, args, facts re-read from the backend); single use, 24 h, dual approval, cooling-off, call-back exclusion                                                                                                        |
| `starter/gateway/backends.py`                         | the gateway's own MCP client (run facts, screening, duplicate lookups) and tool pinning against what each backend serves _now_                                                                                                                         |
| `starter/gateway/state.py`                            | durable state in `runtime/gateway_state.json` (atomic writes) and the hash-chained `runtime/gateway_audit.jsonl`                                                                                                                                       |

Extra admin routes: `GET /admin/audit/verify` (walks the hash chain), `GET /admin/integrity` (pins and disabled tools),
`POST /admin/integrity/{tool}/repin` (a finance controller or above re-pins a reviewed tool with their own token).

**Windows:** `arvenza/stack.py` uses `os.killpg`, so run the stack, tests and harness under WSL or Linux/macOS.
Keep the runtime on the Linux filesystem (for example `export ARVENZA_RUNTIME=$HOME/fgruntime`) so SQLite locking is reliable.
