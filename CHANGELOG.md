# Changelog

All notable changes to `@nulvey/mcp` are documented in this file.

## [2.1.1] - 2026-12-30

### Security
- Replaced unbounded `readline` buffering with a streaming bounded stdio JSON-RPC frame reader enforcing the `10 MiB` limit in constant memory before allocating full frames.
- Expanded secret redaction patterns (`priv_`, `sk_`, `ghp_`, `github_pat_`, AWS key prefixes, `#k=` fragments, Bearer tokens) and recursive webhook signing secret redaction.
- Tightened origin validation and rejected localhost origins when running in production mode.

### Changed
- Updated canonical support contact to `support@nulvey.nexatools.in`.

## [2.1.0] - 2026-12-26

### Added
- 42 annotated MCP tools, 9 live workspace resources, and 6 workflow prompts.
- Offline `--list-tools` and live `--check` CLI flags.
- Support for MCP protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05`.
