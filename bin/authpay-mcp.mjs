#!/usr/bin/env node
import { TOOL_DEFINITIONS, callTool, envChecklist, runDoctor } from '../src/tools.mjs';
import { verifyWebhookSignature } from '../src/crypto.mjs';

const VERSION = '0.1.1';
const SERVER_INFO = { name: 'authpay-mcp', version: VERSION };

function argVal(args, flag) {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

function handleRpc(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion ?? '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOL_DEFINITIONS } };
  }
  if (method === 'tools/call') {
    try {
      const data = callTool(params?.name, params?.arguments ?? {});
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }], isError: false },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: String(err.message ?? err) }) }], isError: true },
      };
    }
  }
  if (id === undefined || id === null) return null;
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function startStdioServer() {
  let buf = Buffer.alloc(0);
  let useContentLength = false;

  function writeMsg(obj) {
    const json = JSON.stringify(obj);
    if (useContentLength) {
      const len = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  }

  process.stdin.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length > 0) {
      const preview = buf.subarray(0, 32).toString('utf8');
      if (preview.startsWith('Content-Length:')) {
        useContentLength = true;
        const headerEnd = buf.indexOf('\r\n\r\n');
        if (headerEnd < 0) return;
        const match = /Content-Length:\s*(\d+)/i.exec(buf.subarray(0, headerEnd).toString('utf8'));
        if (!match) {
          buf = buf.subarray(headerEnd + 4);
          continue;
        }
        const len = Number(match[1]);
        const total = headerEnd + 4 + len;
        if (buf.length < total) return;
        const body = buf.subarray(headerEnd + 4, total).toString('utf8');
        buf = buf.subarray(total);
        try {
          const reply = handleRpc(JSON.parse(body));
          if (reply) writeMsg(reply);
        } catch (err) {
          writeMsg({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err.message) } });
        }
      } else {
        const nl = buf.indexOf('\n');
        if (nl < 0) return;
        const line = buf.subarray(0, nl).toString('utf8').trim();
        buf = buf.subarray(nl + 1);
        if (!line) continue;
        try {
          const reply = handleRpc(JSON.parse(line));
          if (reply) writeMsg(reply);
        } catch (err) {
          writeMsg({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err.message) } });
        }
      }
    }
  });
}

const args = process.argv.slice(2);
const cmd = args[0] ?? 'serve';

if (cmd === 'serve') {
  startStdioServer();
} else if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
  console.log(`authpay-mcp ${VERSION}`);
} else if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
  console.log(
    `authpay-mcp ${VERSION} — Zero-dependency Auth & Payment MCP Server + CLI\n\n` +
    `Usage:\n` +
    `  authpay-mcp [serve]                                      Start MCP stdio server (7 tools)\n` +
    `  authpay-mcp doctor [dir]                                 Run 10-point auth & billing audit\n` +
    `  authpay-mcp checklist [--auth clerk] [--billing stripe]  Print .env.example & go-live checklist\n` +
    `  authpay-mcp verify-webhook --provider stripe --body '...' --sig '...' --secret '...'\n` +
    `  authpay-mcp --version`
  );
} else if (cmd === 'doctor') {
  const rep = runDoctor(args[1] ?? '.');
  console.log(JSON.stringify(rep, null, 2));
  process.exit(rep.ok ? 0 : 1);
} else if (cmd === 'checklist') {
  const rep = envChecklist({ auth: argVal(args, '--auth') ?? 'clerk', billing: argVal(args, '--billing') ?? 'stripe' });
  console.log(JSON.stringify(rep, null, 2));
} else if (cmd === 'verify-webhook') {
  const rep = verifyWebhookSignature({
    provider: argVal(args, '--provider') ?? 'stripe',
    rawBody: argVal(args, '--body') ?? '',
    signatureHeader: argVal(args, '--sig') ?? '',
    secret: argVal(args, '--secret') ?? '',
  });
  console.log(JSON.stringify(rep, null, 2));
  process.exit(rep.ok ? 0 : 1);
} else {
  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}
