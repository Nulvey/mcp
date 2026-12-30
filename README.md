# @nulvey/mcp

Official stdio [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server for **Nulvey** (`https://nulvey.nexatools.in`).

Supports MCP protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05` with **42 annotated tools**, **9 live workspace resources**, and **6 workflow prompts** — zero runtime dependencies.

> Prefer zero local setup? Nulvey also offers a remote Streamable HTTP MCP endpoint at `https://nulvey-api.nexatools.in/mcp`.

## Quick start (`npx`)

Add `@nulvey/mcp` to your MCP client config (Claude Code, Cursor, Codex, Antigravity):

```json
{
  "mcpServers": {
    "nulvey": {
      "command": "npx",
      "args": ["-y", "@nulvey/mcp"],
      "env": {
        "NULVEY_API_KEY": "nv_live_your_key_here"
      }
    }
  }
}
```

Use an `nv_test_...` key (or `dry_run: true`) for testing without sending live emails or consuming quota.

## Diagnostics & CLI flags

```bash
npx -y @nulvey/mcp --list-tools   # Inspect all 42 tools, 9 resources, and 6 prompts offline
npx -y @nulvey/mcp --check        # Verify HTTPS origin, API key, and live /v1/domains reachability
npx -y @nulvey/mcp --version      # Print version
npx -y @nulvey/mcp --help         # Usage help
```

## Environment variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `NULVEY_API_KEY` | Yes | — | Scoped Nulvey API key (`nv_live_...` or `nv_test_...`). |
| `NULVEY_API_BASE_URL` | No | `https://nulvey-api.nexatools.in` | HTTPS API origin (or `http://localhost` for local dev). |

## Included tools (42)

- **Emails & batch (7):** `nulvey_send_email`, `nulvey_send_batch`, `nulvey_list_emails`, `nulvey_get_email`, `nulvey_reschedule_email`, `nulvey_cancel_email`, `nulvey_analyze_deliverability`
- **One-time `<secret>` vaults (2):** `nulvey_peek_vault` (scanner-safe status), `nulvey_revoke_vault` (sender kill-switch). *(Secret reveal is deliberately excluded so one-time secrets never enter model context.)*
- **Observability (2):** `nulvey_get_metrics`, `nulvey_list_logs`
- **Domains (8):** `nulvey_list_domains`, `nulvey_get_domain`, `nulvey_add_domain`, `nulvey_update_domain`, `nulvey_verify_domain`, `nulvey_force_refresh_dns`, `nulvey_get_domain_recommendations`, `nulvey_delete_domain`
- **Webhooks (6):** `nulvey_list_webhooks`, `nulvey_create_webhook` (signing secret redacted), `nulvey_test_webhook`, `nulvey_list_webhook_deliveries`, `nulvey_replay_webhook_delivery`, `nulvey_delete_webhook`
- **Audiences & contacts (7):** `nulvey_list_audiences`, `nulvey_create_audience`, `nulvey_delete_audience`, `nulvey_list_contacts`, `nulvey_upsert_contact`, `nulvey_update_contact`, `nulvey_delete_contact`
- **Broadcasts (4):** `nulvey_list_broadcasts`, `nulvey_create_broadcast`, `nulvey_send_broadcast`, `nulvey_delete_broadcast`
- **Suppressions (3):** `nulvey_list_suppressions`, `nulvey_add_suppression`, `nulvey_remove_suppression`
- **Templates — paid recurring plans (3):** `nulvey_list_templates`, `nulvey_get_template`, `nulvey_render_template`

## Resources (9) & prompts (6)

- **Resources:** `nulvey://workspace/domains`, `nulvey://workspace/metrics`, `nulvey://workspace/logs`, `nulvey://workspace/webhooks`, `nulvey://workspace/suppressions`, `nulvey://workspace/audiences`, `nulvey://workspace/broadcasts`, `nulvey://workspace/templates`, `nulvey://docs/setup`
- **Prompts:** `setup-domain-and-send`, `audit-deliverability`, `send-secret-email`, `launch-broadcast`, `debug-webhook-delivery`, `rotate-domain-dns`

## Security

- Strict HTTPS/localhost API origin validation, `redirect: 'manual'`, and resource ID path-traversal protection.
- Automatic redaction of API keys (`nv_`, `zk_`, `re_`, `nx_`), webhook signing secrets (`whsec_`), and Bearer tokens.
- Deliberately omits high-blast-radius operations (`reveal_vault`, API key creation/rotation, and `logs.purge`).
- Strict MCP stdio framing (`stdout` carries newline-delimited JSON-RPC 2.0 only; warnings go to `stderr`).

## Build & test from source

`@nulvey/mcp` ships zero runtime dependencies. To run tests offline or rebuild `bin/nulvey-mcp.mjs` from `src/`:

```bash
npm test
npx esbuild src/cli.ts --bundle --platform=node --target=node18 --format=esm \
  --packages=external --banner:js="#!/usr/bin/env node" --outfile=bin/nulvey-mcp.mjs
```

## Links

- GitHub: https://github.com/nulvey/mcp
- Documentation: https://nulvey.nexatools.in/docs/mcp-server
- Agent setup guide: https://nulvey.nexatools.in/setup.md
- TypeScript SDK: [`nulvey`](https://github.com/nulvey/sdk)
- Inbound SMTP daemon: [`nulvey-inbound-smtp`](https://github.com/nulvey/inbound-smtp)
- Support: support@nulvey.nexatools.in

## License

MIT
