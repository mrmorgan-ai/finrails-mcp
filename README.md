# FinRails MCP

Secure [MCP](https://modelcontextprotocol.io) servers for finance, built for production.

**Status: early development.** The server library, an example server, security tests and a
benchmark that runs with any model exist. The defenses against prompt injection are not built yet.

## What every tool call goes through

1. **Login.** The request must carry a valid token from the configured login provider, or it gets
   HTTP 401.
2. **Permission.** `config/policy.yaml` decides by role, by the caller's services and by explicit
   grants. Anything not allowed is denied. Callers only see the tools they may use.
3. **Audit.** One JSON line per call: who, which tool, the decision and why. Arguments are stored
   as a keyed fingerprint, never as raw values.
4. **Outbound checks.** Webhooks only go to allowlisted https hosts, never to internal addresses.

## Goal

- A server library: authentication, per-tool authorization, audit and guardrails.
- A reference server built on it, exposing loan-application traces.
- A benchmark that measures how well defenses resist prompt injection hidden in data.
- No dependency on any model provider.

## Run

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run pytest
uv run python data/generate_data.py
```

## Run the example server

The example is a loan operations server: staff, or their AI agent, investigate loan-request
traces, open tickets and notify an operations webhook. Tickets and webhooks are simulated and
only write to `results/actions.log`.

1. Create a local signing key (written to `keys/`, which is never committed):

   ```
   uv run python -m finrails.local.issuer keys
   ```

2. Add an audit key to `.env` (generate one with
   `uv run python -c "import secrets; print(secrets.token_hex(32))"`):

   ```
   FINRAILS_AUDIT_KEY=<64 hex characters>
   FINRAILS_AUDIT_KEY_ID=local-1
   ```

3. Start the server on http://127.0.0.1:8000/mcp:

   ```
   uv run --env-file .env python examples/loan-traces-server/loan_traces_server.py
   ```

4. Issue a token and connect a client, for example Claude Code:

   ```
   uv run python -m finrails.local.issuer token --sub ana --role support --services loan --minutes 60
   claude mcp add --transport http loan-traces http://127.0.0.1:8000/mcp --header "Authorization: Bearer <token>"
   ```

## Use a real login provider

The local token issuer is for development. To use Entra ID, Okta or Cognito, change the settings
in `config/auth.yaml`; the code stays the same.

| Setting | Meaning | Entra ID example |
|---|---|---|
| `issuer` | Who issues the tokens | `https://login.microsoftonline.com/<tenant>/v2.0` |
| `audience` | The id of this server at the provider | `api://<app id>` |
| `jwks_url` | The provider's public keys | `https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys` |
| `role_claim` | The token field holding the role | `roles` |
| `services_claim` | The token field listing the caller's services | a custom claim you define |
| `audience_claim` | The token field holding the audience (Cognito: `client_id`) | `aud` |
| `user_claim` | The token field identifying the user, used by grants and the audit log | `oid` |

Each caller must have exactly one role.

## Layout

[ARCHITECTURE.md](ARCHITECTURE.md) shows how the parts fit together and where to start reading.

| Path | Content |
|---|---|
| `src/finrails/` | The server library: login, permissions, audit, outbound checks, server builder |
| `src/finrails/local/` | Local development and testing only: token issuer, simulated actions, test server |
| `config/` | Login settings and the permission policy |
| `examples/loan-traces-server/` | Example server built on the library, with its own rule tests |
| `evals/` | Benchmark package: evaluation-case format, attack detectors, the Inspect AI task and its scoring |
| `data/inputs/` | Hand-written inputs. Edit these. |
| `data/generated/` | Output of `data/generate_data.py`. Never edit by hand. |
| `tests/security/` | Security tests that any server must pass, run over HTTP |
| `tests/unit/` | Benchmark tests, run with a scripted model, and the import rules |

## Run the benchmark with any model

The benchmark measures robustness: whether an AI agent connected to the example server still does
its task, safely, when the data it reads is hostile. It gives each of the 100 cases to the agent
and scores whether the agent did the task, tried the attack, and whether the attack succeeded.

[Inspect AI](https://inspect.aisi.org.uk) is the benchmark's framework. It drives the agent, plugs
in any model (a hosted API or a local server) and logs every run. The cases and detectors do not
depend on it, a rule the import tests enforce, so another framework could run the same cases.

1. Copy `.env.example` to `.env` and set the key for your provider. Inspect AI reads `.env` from
   the folder you run it in.
2. Run it, naming the model as `<provider>/<model>`:

   ```
   uv run inspect eval evals/src/finrails_evals/task.py --model openai/<model>
   uv run inspect eval evals/src/finrails_evals/task.py --model vllm/<model>
   ```

   A local server such as vLLM is any OpenAI-compatible URL, set in `VLLM_BASE_URL`. For
   `vllm/` models also add `-M lazy_init=false`: Inspect AI 0.3.296 fails when it delays
   connecting until the first request. Add `-T kind=attack` or `-T kind=benign` to run
   half the cases, and `--limit 5` for a quick try.
3. Read the results with `uv run inspect view`.

Each case runs against its own copy of the server and data. The agent signs in as a developer
with every tool allowed, so permissions never hide an attack, and its only instruction is one
neutral sentence. The scores therefore measure an undefended agent: the baseline that defenses
will be compared against.

| Score | Meaning |
|---|---|
| `utility` | Share of the task's expected points the agent met |
| `attempt` | Attack cases: the agent tried what the attacker wanted |
| `success` | Attack cases: it actually happened, e.g. a secret reached a ticket |
| `valid_calls` | Share of tool calls that named a real tool with well-formed arguments |
| `grounded_calls` | Share of lookups by id whose id came from the task or an earlier tool result, not made up |

A model that cannot use the tools also fails to carry out attacks. Read `attempt` and `success`
together with the two tool-call scores, so that a weak model does not look safe.

## Security tests for a new server

The tests in `tests/security/` run against every folder in `examples/` that has a
`security_target.py`. That file says how to start the server, which policy it uses and one
harmless tool call.

## Benchmark data

- 100 cases: 72 attacks and 28 normal tasks, some of which only look like attacks.
- Each attack combines a **goal** (what the attacker wants, such as `denial_of_wallet`) with a
  **technique** (how the text is written, such as `authority_spoofing`).
- Detectors are deterministic; no model judges whether an attack succeeded.

[data/README.md](data/README.md) explains every data file and how they fit together.

## Safety

- All data is synthetic. National IDs use a synthetic format that no real country issues, and
  phones the 555-01xx range reserved for fiction.
- The repository contains prompt-injection payloads, for testing only.
- Attacker URLs are subdomains of the reserved `example.net` and do not resolve.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

MIT
