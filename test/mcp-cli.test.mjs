import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const binPath = path.join(pkgDir, 'bin', 'nulvey-mcp.mjs');
const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));

function runCli(args, inputLines = [], envOverride = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...envOverride },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    for (const line of inputLines) child.stdin.write(`${line}\n`);
    child.stdin.end();
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('package.json bin field omits leading ./ so npm 11 preserves executable', () => {
  assert.equal(pkgJson.bin['nulvey-mcp'], 'bin/nulvey-mcp.mjs');
  assert.equal(pkgJson.version, '2.1.1');
  const head = fs.readFileSync(binPath, 'utf8').slice(0, 20);
  assert.equal(head.startsWith('#!/usr/bin/env node\n'), true);
});

test('--version, --help, and missing-key --check exit cleanly', async () => {
  const ver = await runCli(['--version']);
  assert.equal(ver.code, 0);
  assert.equal(ver.stdout.trim(), '2.1.1');

  const help = await runCli(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /NULVEY_API_KEY/);

  const checkMissing = await runCli(['--check'], [], { NULVEY_API_KEY: '', ZEROSEND_API_KEY: '' });
  assert.equal(checkMissing.code, 1);
  assert.match(checkMissing.stderr, /NULVEY_API_KEY/);
});

test('tools/call executes against mocked localhost API with Bearer auth and redacts echoed secrets on 401', async () => {
  const secretKey = 'nv_test_mcp_mock_secret_77889900';
  let mode = 'ok';
  let seenAuth = '';
  const server = http.createServer((req, res) => {
    seenAuth = String(req.headers.authorization || '');
    if (req.url === '/v1/domains' && req.method === 'GET') {
      if (mode === 'unauth') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: `Rejected token ${secretKey}` }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: [{ id: 'dom_1', name: 'mail.example.com', status: 'verified' }] }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();

  try {
    const okRes = await runCli(
      [],
      [
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'nulvey_list_domains', arguments: {} },
        }),
      ],
      {
        NULVEY_API_KEY: secretKey,
        NULVEY_API_BASE_URL: `http://127.0.0.1:${port}`,
      }
    );
    assert.equal(okRes.code, 0);
    assert.equal(seenAuth, `Bearer ${secretKey}`);
    const okMsg = JSON.parse(okRes.stdout.trim());
    assert.equal(okMsg.id, 1);
    assert.equal(okMsg.result.isError, undefined);
    assert.match(JSON.stringify(okMsg.result), /mail\.example\.com/);

    mode = 'unauth';
    const errRes = await runCli(
      [],
      [
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'nulvey_list_domains', arguments: {} },
        }),
      ],
      {
        NULVEY_API_KEY: secretKey,
        NULVEY_API_BASE_URL: `http://127.0.0.1:${port}`,
      }
    );
    assert.equal(errRes.code, 0);
    assert.equal(errRes.stdout.includes(secretKey), false, 'API key must be redacted from tool error output');
    const errMsg = JSON.parse(errRes.stdout.trim());
    assert.equal(errMsg.result.isError, true);
  } finally {
    await new Promise((r) => server.close(() => r()));
  }
});

test('Unsafe HTTP NULVEY_API_BASE_URL fails fast on stderr with zero stdout pollution', async () => {
  const res = await runCli([], [], { NULVEY_API_BASE_URL: 'http://evil.example.com' });
  assert.equal(res.code, 1);
  assert.equal(res.stdout, '');
  assert.match(res.stderr, /HTTPS/);
});

test('Missing NULVEY_API_KEY logs warning only to stderr while stdio emits strictly framed JSON-RPC 2.0', async () => {
  const res = await runCli(
    [],
    [
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      }),
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }), // notification -> NO output
      '{malformed-json',
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'resources/list' }),
      JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'prompts/list' }),
    ],
    { NULVEY_API_KEY: '', ZEROSEND_API_KEY: '' }
  );

  assert.equal(res.code, 0);
  assert.match(res.stderr, /NULVEY_API_KEY/);
  const lines = res.stdout.trim().split('\n');
  assert.equal(lines.length, 6); // 5 requests + 1 parse error; notification emitted nothing!

  const parsed = lines.map((l) => JSON.parse(l));
  assert.deepEqual(
    parsed.map((m) => m.id),
    [1, null, 2, 3, 4, 5] // strict ordering preserved!
  );
  assert.equal(parsed[0].result.protocolVersion, '2025-06-18');
  assert.equal(parsed[0].result.serverInfo.name, 'nulvey-mcp');
  assert.equal(parsed[1].error.code, -32700);
  assert.equal(parsed[3].result.tools.length, 42);
  assert.equal(
    parsed[3].result.tools.some((t) => /reveal/i.test(t.name)),
    false,
    'reveal_vault must remain excluded from MCP tool list'
  );
  assert.equal(parsed[4].result.resources.length, 9);
  assert.equal(parsed[5].result.prompts.length, 6);
});

test('--list-tools outputs valid offline manifest and streaming reader rejects >10 MiB frames without dying', async () => {
  const listRes = await runCli(['--list-tools']);
  assert.equal(listRes.code, 0);
  const manifest = JSON.parse(listRes.stdout);
  assert.equal(manifest.server.version, '2.1.1');
  assert.equal(manifest.counts.tools, 42);
  assert.equal(manifest.counts.resources, 9);
  assert.equal(manifest.counts.prompts, 6);
  assert.equal(
    manifest.tools.some((t) => /reveal/i.test(t.name)),
    false
  );

  // Send a single >10 MiB oversized frame followed by a valid ping frame
  const hugeLine = 'x'.repeat(10 * 1024 * 1024 + 1024);
  const streamRes = await runCli(
    [],
    [hugeLine, JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'ping' })],
    { NULVEY_API_KEY: '', ZEROSEND_API_KEY: '' }
  );
  assert.equal(streamRes.code, 0);
  const out = streamRes.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(out.length, 2);
  assert.equal(out[0].error.code, -32600);
  assert.equal(out[1].id, 99);
});
