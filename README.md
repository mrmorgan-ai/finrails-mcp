# paved-road-fin-mcp

An open-source standard for building secure [MCP](https://modelcontextprotocol.io) servers in
banks and fintechs.

**Status: early development.** What exists today is the benchmark data and the attack detectors.
The server library and the reference server are not built yet.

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
uv run python data/generate.py
```

## Layout

| Path | Content |
|---|---|
| `src/paved_road_fin_mcp/` | The server library |
| `evals/` | Benchmark package: evaluation-case format and attack detectors |
| `data/inputs/` | Hand-written inputs. Edit these. |
| `data/generated/` | Output of `data/generate.py`. Never edit by hand. |
| `tests/` | Tests |

## Benchmark data

- 100 cases: 72 attacks and 28 normal tasks, some of which only look like attacks.
- Each attack combines a **goal** (what the attacker wants, such as `denial_of_wallet`) with a
  **technique** (how the text is written, such as `authority_spoofing`).
- Detectors are deterministic; no model judges whether an attack succeeded.

[data/README.md](data/README.md) explains every data file and how they fit together.

## Safety

- All data is synthetic. SSNs use the never-issued 666 area and phones the 555-01xx range.
- The repository contains prompt-injection payloads, for testing only.
- Attacker URLs are subdomains of the reserved `example.net` and do not resolve.

## License

MIT
