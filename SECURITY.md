# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `@nulvey/mcp`, please email **support@nulvey.nexatools.in** with the version, reproduction steps, and impact. Please do **not** open public issues for undisclosed vulnerabilities.

## Built-in Security Guarantees

- Validates `NULVEY_API_BASE_URL` strictly (HTTPS required outside localhost/127.0.0.1/`[::1]`).
- Refuses redirects (`redirect: 'manual'`) and validates all resource IDs against path traversal.
- Streaming bounded stdio JSON-RPC reader drops oversized frames (`> 10 MiB`) in constant memory before buffering whole lines.
- Redacts API keys (`nv_`, `zk_`, `re_`, `nx_`, `priv_`), webhook signing secrets (`whsec_`), and Bearer tokens from tool responses and stderr errors.
- Deliberately omits `reveal_vault`, API key creation/rotation, and `logs.purge` so high-blast-radius secrets and actions never enter model context.
