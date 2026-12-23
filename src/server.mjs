import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDomain, auditBatch } from './core/auditor.mjs';
import { recordUsageEvent } from './core/storage.mjs';
import {
  verifyPolarWebhookSignature,
  handlePolarWebhookEvent,
  validateApiKey,
} from './billing/polar.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');
const PORT = Number(process.env.PORT || 3000);

// Lightweight in-memory rate limiter for free tier (10 audits / hour / IP)
const freeRateMap = new Map();
const FREE_HOURLY_LIMIT = 10;

function checkFreeRateLimit(ip) {
  const now = Date.now();
  const entry = freeRateMap.get(ip) || { count: 0, resetAt: now + 3600_000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 3600_000;
  }
  if (entry.count >= FREE_HOURLY_LIMIT) {
    return { allowed: false, remaining: 0, resetAt: entry.resetAt };
  }
  entry.count += 1;
  freeRateMap.set(ip, entry);
  return { allowed: true, remaining: FREE_HOURLY_LIMIT - entry.count, resetAt: entry.resetAt };
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type, authorization',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    ...extraHeaders,
  });
  res.end(body);
}

async function readBody(req, maxBytes = 100_000) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  }
  return raw;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

export function createServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-headers': 'content-type, authorization',
        'access-control-allow-methods': 'GET, POST, OPTIONS',
      });
      return res.end();
    }

    // Health endpoint
    if (url.pathname === '/api/v1/health' && req.method === 'GET') {
      return sendJson(res, 200, {
        status: 'ok',
        service: 'trustpulse-api',
        version: '1.0.0',
        uptimeSec: Math.round(process.uptime()),
        timestamp: new Date().toISOString(),
      });
    }

    // Polar.sh Webhook endpoint (automatic API key provisioning)
    if (url.pathname === '/api/v1/webhooks/polar' && req.method === 'POST') {
      try {
        const rawBody = await readBody(req);
        const secret = process.env.POLAR_WEBHOOK_SECRET;
        if (!secret) {
          return sendJson(res, 503, { error: 'POLAR_WEBHOOK_SECRET not configured on server' });
        }
        const valid = verifyPolarWebhookSignature(rawBody, req.headers, secret);
        if (!valid) {
          return sendJson(res, 401, { error: 'Invalid Polar webhook signature' });
        }
        const event = JSON.parse(rawBody);
        const outcome = await handlePolarWebhookEvent(event);
        await recordUsageEvent({ type: 'polar_webhook', eventType: event.type, outcome });
        return sendJson(res, 200, { received: true, outcome });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    // Single Domain Audit: GET /api/v1/audit?domain=stripe.com
    if (url.pathname === '/api/v1/audit' && req.method === 'GET') {
      const domain = url.searchParams.get('domain');
      if (!domain) {
        return sendJson(res, 400, { error: 'Missing required query parameter: domain' });
      }

      const authHeader = req.headers.authorization || '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
      const keyRecord = await validateApiKey(token);

      if (!keyRecord) {
        const limit = checkFreeRateLimit(ip);
        if (!limit.allowed) {
          return sendJson(res, 429, {
            error: 'Free tier rate limit reached (10 audits/hour). Upgrade to TrustPulse Pro for 5,000 audits/month.',
            upgradeUrl: process.env.POLAR_PRO_CHECKOUT_URL || '/#pricing',
          });
        }
      }

      try {
        const includeMarkdown = url.searchParams.get('markdown') !== 'false';
        const report = await auditDomain(domain, { includeMarkdown });
        await recordUsageEvent({
          type: 'api_audit',
          domain: report.domain,
          tier: keyRecord ? keyRecord.tier : 'free',
          score: report.score.totalScore,
          durationMs: report.durationMs,
        });
        return sendJson(res, 200, report);
      } catch (err) {
        await recordUsageEvent({ type: 'api_audit_error', domain, error: err.message });
        return sendJson(res, 422, { error: err.message });
      }
    }

    // Batch Domain Audit (Pro/Agency API key required): POST /api/v1/batch
    if (url.pathname === '/api/v1/batch' && req.method === 'POST') {
      const authHeader = req.headers.authorization || '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
      const keyRecord = await validateApiKey(token);
      if (!keyRecord) {
        return sendJson(res, 401, {
          error: 'Batch auditing requires a TrustPulse Pro or Agency API key (Authorization: Bearer tp_live_...).',
          upgradeUrl: process.env.POLAR_PRO_CHECKOUT_URL || '/#pricing',
        });
      }
      try {
        const raw = await readBody(req);
        const body = JSON.parse(raw);
        const domains = Array.isArray(body.domains) ? body.domains.slice(0, 50) : [];
        if (!domains.length) return sendJson(res, 400, { error: 'Provide a non-empty domains array' });
        const result = await auditBatch(domains, { includeMarkdown: Boolean(body.includeMarkdown) });
        await recordUsageEvent({ type: 'api_batch', count: domains.length, tier: keyRecord.tier });
        return sendJson(res, 200, result);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    // Serve static landing page & dashboard from /public
    if (req.method === 'GET') {
      const safePath = url.pathname === '/' ? '/index.html' : path.normalize(url.pathname).replace(/^(\.\.[/\\])+/, '');
      const filePath = path.join(PUBLIC_DIR, safePath);
      try {
        const content = await fs.readFile(filePath);
        const ext = path.extname(filePath);
        res.writeHead(200, {
          'content-type': MIME_TYPES[ext] || 'application/octet-stream',
          'x-content-type-options': 'nosniff',
        });
        return res.end(content);
      } catch {
        return sendJson(res, 404, { error: 'Not found' });
      }
    }

    return sendJson(res, 405, { error: 'Method not allowed' });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const server = createServer();
  server.listen(PORT, () => {
    console.log(`TrustPulse API & Dashboard listening on http://localhost:${PORT}`);
  });
}
