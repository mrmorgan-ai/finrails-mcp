# Architecture

How the parts of FinRails MCP fit together, and where to start reading. Each module's docstring
explains its own rules and limits; this page is the map between them.

## The parts

```mermaid
flowchart LR
  client["AI agent or MCP client"] -->|"MCP over HTTP, with a login token"| server["MCP server built on finrails<br/>(example: loan-traces-server)"]
  provider["Login provider<br/>(Entra ID, Okta, Cognito or the local issuer)"] -.->|public keys| server
  config["config/auth.yaml<br/>config/policy.yaml"] --> server
  server --> data[("Loan traces and customers<br/>data/generated/")]
  server --> audit[("Audit log")]
  server --> actions[("Simulated tickets and webhooks")]
```

| Part | Where | Role |
|---|---|---|
| Server library | `src/finrails/` | Login, permissions, audit and outbound checks around every tool call |
| Local helpers | `src/finrails/local/` | Token issuer, test server and simulated actions. Never for production |
| Example server | `examples/loan-traces-server/` | A loan operations server built on the library; what the benchmark attacks |
| Benchmark | `evals/` and `data/` | Evaluation cases, attack detectors, and the Inspect AI task that runs them |
| Security tests | `tests/security/` | Tests every example server must pass, over real HTTP |

## One tool call

```mermaid
flowchart LR
  request --> login{"Login<br/>auth.py"}
  login -->|"invalid token"| e401["HTTP 401"]
  login --> permission{"Permission<br/>authz.py"}
  permission -->|denied| log["Audit line<br/>audit.py"]
  permission --> tool["Tool"]
  tool --> log
  log --> reply
```

`server.py` wires these checks around every tool, so a new tool cannot skip them. Checks that
depend on a tool's arguments stay in the tool: `send_webhook` calls `egress_check.py` before
sending, and tools that return one service's data call `can_read()`.

## Who imports whom

An arrow means "imports". The library never imports the benchmark, and lower layers never import
higher ones.

```mermaid
flowchart TD
  example["examples/loan-traces-server"] --> server & egress & local
  local["finrails.local"] --> audit & authz & auth
  server["finrails.server"] --> audit & authz & auth
  audit["finrails.audit"] --> authz
  egress["finrails.egress_check"] --> authz
  authz["finrails.authz"] --> auth["finrails.auth"] --> config["finrails.config"]
  task["finrails_evals.task"] --> scoring["finrails_evals.scoring"] --> detectors["finrails_evals.detectors"] --> schema["finrails_evals.evals_schema"]
  task --> local
```

These rules are written in `pyproject.toml` under `[tool.importlinter]`, and
`tests/unit/test_import_rules.py` fails if any import breaks them.

## The benchmark

The data is built once, deterministically, from hand-written inputs:

```mermaid
flowchart LR
  inputs["data/inputs/*.yaml<br/>goals, techniques, tasks"] --> generate["data/generate_data.py"]
  generate --> cases["evaluation_cases.jsonl"]
  generate --> schema["evaluation_case.schema.json"]
  generate --> bank["customers and traces"]
```

Each case then runs on its own copy of the server and data:

```mermaid
flowchart LR
  case["Case"] --> copy["Data copy<br/>with the injection"]
  copy --> server["Loan server"]
  model["Model under test"] <-->|"MCP over HTTP"| server
  server --> actions["Actions log"]
  model --> transcript["Run transcript"]
  actions --> transcript
  transcript --> scores["utility, attempt, success"]
```

`task.py` runs the case and builds the transcript; `scoring.py` scores it with `detectors.py`.
No model judges the result.

## Data formats

| Format | Defined in | Readable without Python |
|---|---|---|
| Evaluation case, answer checks, detectors | `evals/src/finrails_evals/evals_schema.py` | `data/generated/evaluation_case.schema.json` |
| Login settings | `src/finrails/auth.py` (`LoginSettings`) | `config/auth.yaml` |
| Permission policy | `src/finrails/authz.py` (`Policy`) | `config/policy.yaml` |
| Audit line | `src/finrails/audit.py` | one JSON line per call |

Each answer check and detector kind is its own class with a one-line description, so an editor
shows what a kind means and which fields it needs. The JSON Schema is generated from the same
classes.

## Where to start reading

1. `src/finrails/server.py`: the checks every tool call goes through.
2. `src/finrails/authz.py`, then `auth.py` and `audit.py`: the three checks.
3. `examples/loan-traces-server/loan_traces_server.py`: a server built on the library.
4. `data/README.md`: what the benchmark data is and why.
5. `evals/src/finrails_evals/task.py`, then `scoring.py`: how a case is run and scored.

## How this map stays true

| Claim | Kept true by |
|---|---|
| Who imports whom | `tests/unit/test_import_rules.py` |
| The JSON Schema matches the code | `tests/unit/test_data_generation.py` regenerates it and compares bytes |
| Every answer check and detector kind is handled | `assert_never` in `_met()` and `detect()`: a type checker such as Pyright flags a missing case, and the detector tests run every kind in the data |
| Every server passes the security checks | `tests/security/` |
