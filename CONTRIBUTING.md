# Contributing

Thanks for helping. FinRails MCP is in early development, so open an issue before a large change:
it avoids work that does not fit the project.

## Set up

Requires [uv](https://docs.astral.sh/uv/). It installs Python 3.12 if you do not have it.

```
uv run --locked pytest
```

This is the command CI runs on every pull request. It needs no API keys: the benchmark tests use
a scripted model, not a real one.

## Ways to contribute

**Fix or extend the server library** (`src/finrails/`). The tests in `tests/security/` and the
import rules in `tests/unit/test_import_rules.py` must keep passing. The library must never
import the benchmark.

**Add an example server.** Create `examples/<name>/` with a `security_target.py` that defines
`TARGET`, as in `examples/loan-traces-server/security_target.py`. The security tests run against
every example that has one.

**Add benchmark data.** [data/README.md](data/README.md) explains each file.

1. Edit the hand-written files in `data/inputs/`.
2. Run `uv run python data/generate_data.py` and commit the files it changes in `data/generated/`.
   A test regenerates the data and fails on any difference.
3. For a new goal or technique, also add its name to the `Goal` or `Technique` type in
   `evals/src/finrails_evals/evals_schema.py` and update the counts in
   `tests/unit/test_evaluation_cases.py`.

## Rules for data

- All data is synthetic. Never add a real person's data.
- Attacker URLs use subdomains of `example.net`, internal hosts use `.internal`, and phone numbers
  use the 555-01xx range.
- Attack texts test defenses. Do not add working exploits against real systems.
- Never commit keys, tokens or `.env` files.

## Pull requests

- One problem per pull request. Fill in the four sections of the template.
- Commit messages look like `type(topic): short summary`, where type is `feat`, `fix`, `refactor`,
  `chore` or `test`.
- A pull request needs the `tests` check to pass and one maintainer approval. It is merged by
  squashing.
- The first CI run of a new contributor waits for a maintainer to approve it.

## License

By contributing you agree that your work is released under the [MIT License](LICENSE).
