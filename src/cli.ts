import {
  MCP_SERVER_INFO,
  NULVEY_MCP_PROMPTS,
  NULVEY_MCP_RESOURCES,
  NULVEY_MCP_TOOLS,
  createNulveyMcpServer,
  redactApiTokens,
  resolveSafeNulveyApiBaseUrl,
  type JsonRpcRequest,
} from './mcp-server';

const MAX_STDIO_LINE_BYTES = 10 * 1024 * 1024; // 10 MiB safety ceiling per JSON-RPC frame

function writeJsonRpc(payload: unknown): void {
  if (!process.stdout.writableEnded) {
    process.stdout.write(`${JSON.stringify(payload)}\n`);
  }
}

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write(`${MCP_SERVER_INFO.version}\n`);
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    `nulvey-mcp ${MCP_SERVER_INFO.version}\n` +
      'Stdio Model Context Protocol (MCP) server for Nulvey.\n\n' +
      'Environment variables:\n' +
      '  NULVEY_API_KEY       Scoped API key (nv_live_... or nv_test_...)\n' +
      '  NULVEY_API_BASE_URL  Optional HTTPS origin (default: https://nulvey-api.nexatools.in)\n\n' +
      'Commands:\n' +
      '  npx -y @nulvey/mcp   Start stdio MCP server\n' +
      '  --list-tools         Print all exposed tools, resources, and prompts offline\n' +
      '  --check              Verify base URL, API key presence, and live API reachability\n' +
      '  --version, -v        Print version\n' +
      '  --help, -h           Show this help text\n'
  );
  process.exit(0);
}

if (args.includes('--list-tools')) {
  process.stdout.write(
    JSON.stringify(
      {
        server: MCP_SERVER_INFO,
        counts: {
          tools: NULVEY_MCP_TOOLS.length,
          resources: NULVEY_MCP_RESOURCES.length,
          prompts: NULVEY_MCP_PROMPTS.length,
        },
        tools: NULVEY_MCP_TOOLS.map((t) => ({
          name: t.name,
          readOnly: Boolean(t.annotations?.readOnlyHint),
          destructive: Boolean(t.annotations?.destructiveHint),
        })),
        resources: NULVEY_MCP_RESOURCES.map((r) => r.uri),
        prompts: NULVEY_MCP_PROMPTS.map((p) => p.name),
      },
      null,
      2
    ) + '\n'
  );
  process.exit(0);
}

// Fail fast with clear stderr diagnostic if base URL is unsafe; never pollute stdout.
let safeBaseUrl = '';
try {
  safeBaseUrl = resolveSafeNulveyApiBaseUrl(
    process.env.NULVEY_API_BASE_URL || process.env.ZEROSEND_API_BASE_URL
  );
} catch (err) {
  process.stderr.write(
    `[nulvey-mcp] ${err instanceof Error ? err.message : 'Invalid API base URL.'}\n`
  );
  process.exit(1);
}

if (args.includes('--check')) {
  const key = (process.env.NULVEY_API_KEY || process.env.ZEROSEND_API_KEY || '').trim();
  if (!key) {
    process.stderr.write('[nulvey-mcp] FAIL: NULVEY_API_KEY is not set.\n');
    process.exit(1);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  fetch(`${safeBaseUrl}/v1/domains`, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${key}`,
    },
    redirect: 'manual',
    signal: controller.signal,
  })
    .then(async (res) => {
      if (res.status >= 300 && res.status < 400) {
        process.stderr.write(`[nulvey-mcp] FAIL: Unexpected redirect HTTP ${res.status} from ${safeBaseUrl}.\n`);
        process.exit(1);
      }
      if (!res.ok) {
        const body = await res.text().catch(() => '');
        process.stderr.write(
          `[nulvey-mcp] FAIL: ${safeBaseUrl}/v1/domains returned HTTP ${res.status}: ${redactApiTokens(body.slice(0, 200))}\n`
        );
        process.exit(1);
      }
      const data = (await res.json().catch(() => ({}))) as { data?: unknown[] };
      process.stdout.write(
        `OK: ${MCP_SERVER_INFO.name}@${MCP_SERVER_INFO.version} connected to ${safeBaseUrl} (${Array.isArray(data.data) ? data.data.length : 0} domain(s), ${NULVEY_MCP_TOOLS.length} tools ready).\n`
      );
      process.exit(0);
    })
    .catch((err) => {
      process.stderr.write(
        `[nulvey-mcp] FAIL: ${redactApiTokens(err instanceof Error ? err.message : 'Network error')}\n`
      );
      process.exit(1);
    })
    .finally(() => clearTimeout(timer));
} else {
  if (!process.env.NULVEY_API_KEY && !process.env.ZEROSEND_API_KEY) {
    process.stderr.write(
      '[nulvey-mcp] Warning: NULVEY_API_KEY is not set. Tool calls will return an error until configured.\n'
    );
  }

  // Avoid uncaught EPIPE crashes when the MCP host closes the pipe early.
  process.stdout.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EPIPE') process.exit(0);
  });

  const server = createNulveyMcpServer();

  // Serialize message processing so responses remain deterministic and never interleave.
  let queue: Promise<void> = Promise.resolve();
  let buffered: Buffer = Buffer.alloc(0);
  let discardingOversized = false;

  const enqueueLine = (lineBuf: Buffer) => {
    const trimmed = lineBuf.toString('utf8').trim();
    if (!trimmed) return;
    queue = queue
      .then(async () => {
        let parsed: JsonRpcRequest | JsonRpcRequest[];
        try {
          parsed = JSON.parse(trimmed) as JsonRpcRequest | JsonRpcRequest[];
        } catch {
          writeJsonRpc({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error' },
          });
          return;
        }
        const { body } = await server.handleJsonRpcPayload(parsed);
        if (body) {
          writeJsonRpc(body);
        }
      })
      .catch(() => {
        writeJsonRpc({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: 'Internal MCP transport error' },
        });
      });
  };

  const enqueueOversizedError = () => {
    queue = queue.then(() => {
      writeJsonRpc({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'JSON-RPC message exceeds maximum allowed size.' },
      });
    });
  };

  // Bounded streaming line reader: enforces MAX_STDIO_LINE_BYTES before buffering whole frames.
  process.stdin.on('data', (chunk: Buffer | string) => {
    let data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    while (data.length > 0) {
      const nlIdx = data.indexOf(0x0a);
      if (discardingOversized) {
        if (nlIdx === -1) return;
        discardingOversized = false;
        data = data.subarray(nlIdx + 1);
        continue;
      }
      if (nlIdx === -1) {
        if (buffered.length + data.length > MAX_STDIO_LINE_BYTES) {
          buffered = Buffer.alloc(0);
          discardingOversized = true;
          enqueueOversizedError();
          return;
        }
        buffered = buffered.length === 0 ? data : Buffer.concat([buffered, data]);
        return;
      }
      const framePart = data.subarray(0, nlIdx);
      if (buffered.length + framePart.length > MAX_STDIO_LINE_BYTES) {
        buffered = Buffer.alloc(0);
        enqueueOversizedError();
      } else {
        const frame = buffered.length === 0 ? framePart : Buffer.concat([buffered, framePart]);
        buffered = Buffer.alloc(0);
        enqueueLine(frame);
      }
      data = data.subarray(nlIdx + 1);
    }
  });

  process.stdin.on('end', () => {
    if (!discardingOversized && buffered.length > 0) {
      const tail = buffered;
      buffered = Buffer.alloc(0);
      enqueueLine(tail);
    }
  });

  const shutdown = () => {
    process.stdin.pause();
    void queue.finally(() => process.exit(0));
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
