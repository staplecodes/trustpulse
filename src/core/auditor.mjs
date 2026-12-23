import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { auditDns } from './dns-audit.mjs';
import { auditTls } from './tls-audit.mjs';
import { auditHttpHeaders } from './headers-audit.mjs';
import { auditCompliance } from './compliance-audit.mjs';
import { computeTrustScore, generateEvidenceMarkdown } from './scorer.mjs';

export function normalizeDomain(input) {
  if (!input || typeof input !== 'string') {
    throw new Error('Domain must be a non-empty string');
  }
  let cleaned = input.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, '');
  cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0];
  cleaned = cleaned.split(':')[0];
  cleaned = cleaned.replace(/^www\./, '');

  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(cleaned)) {
    throw new Error(`Invalid domain name: "${input}"`);
  }
  return cleaned;
}

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80');
  }
  return true;
}

async function assertPublicDomain(domain) {
  const blockedHosts = ['localhost', 'localhost.localdomain', 'internal', 'local'];
  if (blockedHosts.some((b) => domain === b || domain.endsWith(`.${b}`))) {
    throw new Error(`Blocked internal domain: ${domain}`);
  }
  try {
    const addresses = await dns.lookup(domain, { all: true });
    if (!addresses.length) throw new Error(`DNS resolution returned no addresses for ${domain}`);
    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        throw new Error(`SSRF protection: ${domain} resolves to private IP ${addr.address}`);
      }
    }
  } catch (err) {
    if (err.message.startsWith('SSRF protection') || err.message.startsWith('Blocked internal')) {
      throw err;
    }
    throw new Error(`Domain unreachable or DNS failed for ${domain}: ${err.code || err.message}`);
  }
}

export async function auditDomain(rawDomain, options = {}) {
  const startedAt = Date.now();
  const domain = normalizeDomain(rawDomain);
  await assertPublicDomain(domain);

  const [dnsResult, tlsResult, httpResult] = await Promise.all([
    auditDns(domain),
    auditTls(domain),
    auditHttpHeaders(domain),
  ]);

  const complianceResult = await auditCompliance(
    domain,
    httpResult.homepageHtml,
    httpResult.finalUrl || `https://${domain}/`
  );

  // Strip raw HTML from final output to keep payloads compact and fast
  const { homepageHtml: _discard, ...cleanHttp } = httpResult;

  const score = computeTrustScore({
    tls: tlsResult,
    http: cleanHttp,
    dns: dnsResult,
    compliance: complianceResult,
  });

  const postureMaterial = JSON.stringify({
    tlsProtocol: tlsResult.protocol,
    tlsIssuer: tlsResult.issuer,
    dmarcPolicy: dnsResult.dmarc.policy,
    spfAll: dnsResult.spf.allQualifier,
    hsts: cleanHttp.headers?.strictTransportSecurity?.present ?? false,
    csp: cleanHttp.headers?.contentSecurityPolicy?.present ?? false,
    privacyHash: complianceResult.policies.privacy.contentHash,
    termsHash: complianceResult.policies.terms.contentHash,
    subprocHash: complianceResult.policies.subprocessorsOrDpa.contentHash,
    certs: complianceResult.certificationsClaimed,
  });
  const postureHash = crypto.createHash('sha256').update(postureMaterial).digest('hex').slice(0, 16);

  const report = {
    schemaVersion: '1.0',
    domain,
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    postureHash,
    score,
    tls: tlsResult,
    http: cleanHttp,
    dns: dnsResult,
    compliance: complianceResult,
  };

  if (options.includeMarkdown !== false) {
    report.evidenceMarkdown = generateEvidenceMarkdown(report);
  }

  return report;
}

export async function auditBatch(domains, options = {}) {
  const concurrency = Math.max(1, Math.min(options.concurrency || 4, 10));
  const results = [];
  const errors = [];
  const queue = [...domains];

  const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
    while (queue.length > 0) {
      const target = queue.shift();
      try {
        const res = await auditDomain(target, options);
        results.push(res);
      } catch (err) {
        errors.push({ domain: target, error: err.message });
      }
    }
  });

  await Promise.all(workers);
  return { results, errors };
}
