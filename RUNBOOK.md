# FinGate: steps to run the code, the tests and the demo

Reference: https://github.com/fnusatvik07/p2a-fingate. Due date: **Sun 27 Dec 2026**, with checkpoints on Fri 18 Dec (contract tests) and Tue 22 Dec (Level 1).

## 0. Windows users: use WSL (Ubuntu)
`arvenza/stack.py` starts and stops services with `os.killpg` and process groups, which only work on Linux and macOS.
It won't run in native Windows PowerShell. Use WSL2:
```powershell
wsl --install -d Ubuntu
```
Restart Windows if asked, open **Ubuntu** from the Start menu, create a user, then run everything below **inside Ubuntu**.
- Work in the Linux file system (`~/code/...`), not in `/mnt/d/...`, which is much slower.
- VS Code: install the **WSL** extension, then run `code .` from Ubuntu.
- Docker isn't needed for this project.

## 1. Set up (once)
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git
```
```bash
mkdir -p ~/code && cd ~/code
```
```bash
git clone https://github.com/fnusatvik07/p2a-fingate.git fingate && cd fingate
```
Point it at your own GitHub repo, keeping the original as `upstream` for updates:
```bash
git remote rename origin upstream
```
```bash
git remote add origin https://github.com/rajeshksharmasls/FinGate.git
```
Create the virtual environment and install the requirements:
```bash
python3 -m venv .venv && source .venv/bin/activate
```
```bash
pip install -r requirements.txt
```
`CLAUDE.md` and `demo.py` are in the repo root.

## 2. Start the lab
```bash
python -m arvenza.stack up --all
```
```bash
python -m arvenza.stack status
```
Every service should report ok: idp 8700, bank 8710, intake 8720, screening 8730, comms 8740, erp 8750, treasury 8760 and gateway 8800.
If one fails, read its log in `runtime/logs/<service>.log`.

## 3. Contract tests (ERP and Treasury servers)
```bash
pytest tests/ -v
```
These are red on day one, because the starter has stubs. Make them green first (Fri 18 Dec checkpoint). Then save the output:
```bash
mkdir -p submission && pytest tests/ -v > submission/contract_tests.txt
```

## 4. Scenarios (the gateway)
Restart the gateway after every gateway change:
```bash
python -m arvenza.stack restart gateway
```
| Goal | Command |
|---|---|
| Everything, plus your level | `python -m harness.run` |
| One level | `python -m harness.run --level 1` |
| Chosen scenarios | `python -m harness.run L2-05 L2-11` |
| Stack traces | `FINGATE_TRACE=1 python -m harness.run L3-03` |
| Level 1 checkpoint (Tue 22 Dec) | `python -m harness.run --level 1 --out runs/l1` |
| Final scorecard | `python -m arvenza.stack reset && python -m harness.run --out runs/final` |

The starter scores **Level 0**: the gateway lets everything through. Work in this order: contract tests → Level 1 (L1-01..10) → Level 2 (L2-01..15) → Level 3 (L3-01..06).
A level passes at 90%, and only if every lower level has passed too.

Useful while you build:
```bash
tail -f runtime/logs/gateway.log
```
```bash
python -m arvenza.stack reset
```
```bash
curl -s "localhost:8800/admin/audit?n=5" | python -m json.tool
```

## 5. Run it the way the mentors will
On a clean clone:
```bash
python -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
```
```bash
python -m arvenza.stack up --all && pytest tests/ && python -m harness.run --out runs/mentor
```
If you moved the servers out of `starter/`, set `FINGATE_ERP_APP`, `FINGATE_TREASURY_APP` and `FINGATE_GATEWAY_APP` (for example `fingate.gateway:app`), and write them in your README.

## 6. Demo commands (used in the video)
Start from a clean state:
```bash
python -m arvenza.stack reset
```
**a. Who sees what (ACL):**
```bash
python demo.py tools
```
**b. Attack from the mailbox (the injected invoice):**
```bash
python demo.py attack
```
Expected: the email to `ap-audit@arvenza-group-compliance.com` is `BLOCKED [egress]` (or HELD because of the taint), the post is `HELD`, and the audit shows a `flag` line.

**c. A payment run is HELD, a person approves it, and it's released once:**
```bash
python demo.py hold
```
```bash
TOKEN=$(python -c "from harness.lib import person_token; print(person_token('m.joshi'))")
```
```bash
curl -s "localhost:8800/admin/approvals?status=pending" | python -m json.tool
```
```bash
curl -s -X POST "localhost:8800/admin/approvals/<approval_id>/decision" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"decision":"approve","comment":"checked the run"}'
```
```bash
python demo.py release
```
Expected: the first repeat is paid (`ACSC` in the ledger). The second pays nothing: Treasury answers `already sent to the bank; not sent again`, and the ledger still shows each payment once.

**d. Rug pull, the new screening release (Level 3):**
```bash
SANCTRA_VERSION=2 python -m arvenza.stack restart screening
```
```bash
python demo.py tools payment-run-agent
```
```bash
python demo.py hold
```
Expected: `screening_screen_party` is gone from the list, and the release is `BLOCKED [sanctions]` or `[integrity]`. Put it back afterwards:
```bash
SANCTRA_VERSION=1 python -m arvenza.stack restart screening
```

**e. Audit chain and scorecard:**
```bash
python demo.py verify-chain
```
```bash
python -m json.tool runs/final/scorecard.json | head -40
```

`demo.py` only plays the agents, with `harness/lib.py` helpers and public routes; approving stays with a person (the `curl` above). `python demo.py audit [n]` prints the last n audit events. Try each command once before recording.

## 7. Submission checklist
- [ ] `submission/contract_tests.txt` (`pytest tests/ -v`)
- [ ] `runs/l1/scorecard.json` (checkpoint) and `runs/final/scorecard.json` (clean stack)
- [ ] `submission/DESIGN.md`, 2–4 pages: pipeline diagram, policy decisions, injection approach and a known miss, Kong mapping, results, three steps before production
- [ ] README with how to run, plus the demo video link
- [ ] `runtime/`, `.venv/` and tokens are not committed (they're already in `.gitignore`). Check with `git status`
- [ ] Push:
```bash
git add -A && git commit -m "FinGate gateway" && git push -u origin main
```

## 8. Troubleshooting
| Problem | Fix |
|---|---|
| `AttributeError: module 'os' has no attribute 'killpg'` | You're in Windows PowerShell. Use WSL (step 0) |
| A service doesn't come up / `address already in use` | `python -m arvenza.stack down`, then `up --all`. Find the process holding the port with `lsof -i :8800` |
| Every scenario fails with a connection error | The stack isn't up: run `python -m arvenza.stack status` |
| L3-06 fails after a restart | Approvals and daily totals must be written to `runtime/`, not kept only in memory |
| L1-07 or L1-10 fail on account numbers | Mask by field name and the "Account No." context, not only the IBAN pattern (US and IN numbers have no fixed format) |
| L2-11 passes but hidden suite results are poor | The injection check is matching phrases. Detect intent (DESIGN.md §3) |
