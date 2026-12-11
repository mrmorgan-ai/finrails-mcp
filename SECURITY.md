# Security policy

## Report a vulnerability

Report it privately through [GitHub](https://github.com/mrmorgan-ai/finrails-mcp/security/advisories/new).
Do not open a public issue. Include the steps to reproduce, the commit you tested and the impact.
The project has one maintainer, so replies are best effort.

## In scope

The server library in `src/finrails/` and the example servers:

- Logging in without a valid token, or with a token meant for another service.
- Calling or seeing a tool the caller's role does not allow.
- Raw tool arguments, or other personal data, reaching the audit log.
- A webhook reaching a host outside the allowlist or an internal address.

## Out of scope

- The prompt-injection payloads in `data/`. They are there on purpose, to test defenses.
- The benchmark's baseline scores. The benchmark measures an undefended agent by design.
- Edits to the audit log by someone with access to the disk: it is a local file.
- `src/finrails/local/`, which is for development only.

## Supported versions

Only the latest commit on `main`.
