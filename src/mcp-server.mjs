#!/usr/bin/env node
import readline from 'node:readline';
import { auditDomain, auditBatch } from './core/auditor.mjs';

/**
 * TrustPulse MCP (Model Context Protocol) Stdio Server
 * Enables Claude Desktop, Cursor, Windsurf, and autonomous AI agents to run
 * vendor security, DNS/DMARC, TLS, Trust Center & compliance evidence audits.
 */

const SERVER_INFO = {
  name: 'trustpulse-mcp',
  version: '1.0.0',
};

const TOOLS = [
  {
    name: 'audit_vendor_domain',
    description:
      'Audit a B2B vendor domain for TLS, OWASP HTTP security headers, SPF/DMARC/CAA/MTA-STS DNS posture, RFC 9116 security.txt, Trust Center & compliance claims (SOC 2, ISO 27001, GDPR, HIPAA), AI training clauses, and policy change hashes. Returns a 0-100 Trust Score and grade.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Vendor domain or URL (e.g., stripe.com)' },
        includeMarkdown: { type: 'boolean', description: 'Include SOC 2 / TPRM Markdown evidence report', default: true },
      },
      required: ['domain'],
    },
  },
  {
    name: 'audit_vendor_batch',
    description: 'Audit multiple vendor domains concurrently (up to 10 per call) and return structured JSON results.',
    inputSchema: {
      type: 'object',
      properties: {
        domains: {
          type: 'array',
          items: { type: 'string' },
          description: 'Array of vendor domains to audit',
        },
      },
      required: ['domains'],
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handleRequest(req) {
  const { id, method, params } = req;

  if (method === 'initialize') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
  }

  if (method === 'notifications/initialized') {
    return;
  }

  if (method === 'tools/list') {
    return send({
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    });
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const toolArgs = params?.arguments || {};
    try {
      if (toolName === 'audit_vendor_domain') {
        const result = await auditDomain(toolArgs.domain, {
          includeMarkdown: toolArgs.includeMarkdown !== false,
        });
        return send({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          },
        });
      }

      if (toolName === 'audit_vendor_batch') {
        const domains = Array.isArray(toolArgs.domains) ? toolArgs.domains.slice(0, 10) : [];
        const result = await auditBatch(domains, { includeMarkdown: false });
        return send({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          },
        });
      }

      return send({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      });
    } catch (err) {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: `Error: ${err.message}` }],
        },
      });
    }
  }

  if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    handleRequest(parsed);
  } catch {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
  }
});
