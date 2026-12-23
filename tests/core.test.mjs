import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { parseSpf, parseDmarc } from '../src/core/dns-audit.mjs';
import { analyzeSecurityHeaders } from '../src/core/headers-audit.mjs';
import {
  stripHtmlToNormalizedText,
  detectCertifications,
  detectAiTrainingClauses,
} from '../src/core/compliance-audit.mjs';
import { computeTrustScore, generateEvidenceMarkdown } from '../src/core/scorer.mjs';
import { normalizeDomain, isPrivateIp } from '../src/core/auditor.mjs';
import { diffSnapshots } from '../src/core/diff.mjs';
import { verifyPolarWebhookSignature } from '../src/billing/polar.mjs';

test('normalizeDomain handles URLs, ports, www, and rejects invalid inputs', () => {
  assert.equal(normalizeDomain('https://www.Stripe.com/pricing?a=1'), 'stripe.com');
  assert.equal(normalizeDomain('cloudflare.com:443'), 'cloudflare.com');
  assert.throws(() => normalizeDomain('not a domain'));
  assert.throws(() => normalizeDomain(''));
});

test('isPrivateIp blocks loopback, RFC1918, link-local, and allows public IPs', () => {
  assert.equal(isPrivateIp('127.0.0.1'), true);
  assert.equal(isPrivateIp('10.0.0.5'), true);
  assert.equal(isPrivateIp('192.168.1.10'), true);
  assert.equal(isPrivateIp('169.254.169.254'), true);
  assert.equal(isPrivateIp('::1'), true);
  assert.equal(isPrivateIp('1.1.1.1'), false);
  assert.equal(isPrivateIp('8.8.8.8'), false);
});

test('parseSpf and parseDmarc accurately classify strong vs weak policies', () => {
  const strongSpf = parseSpf(['v=spf1 include:_spf.google.com include:sendgrid.net -all']);
  assert.equal(strongSpf.present, true);
  assert.equal(strongSpf.strength, 'strong');
  assert.equal(strongSpf.lookupMechanisms, 2);
  assert.equal(strongSpf.exceedsRfc7208Limit, false);

  const strongDmarc = parseDmarc(['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com']);
  assert.equal(strongDmarc.present, true);
  assert.equal(strongDmarc.policy, 'reject');
  assert.equal(strongDmarc.strength, 'strong');
  assert.equal(strongDmarc.hasReporting, true);

  const missingDmarc = parseDmarc([]);
  assert.equal(missingDmarc.present, false);
  assert.equal(missingDmarc.policy, 'missing');
});

test('analyzeSecurityHeaders detects OWASP headers and version leakage', () => {
  const map = new Map([
    ['strict-transport-security', 'max-age=31536000; includeSubDomains; preload'],
    ['content-security-policy', "default-src 'self'; frame-ancestors 'none'"],
    ['x-content-type-options', 'nosniff'],
    ['referrer-policy', 'strict-origin-when-cross-origin'],
    ['permissions-policy', 'geolocation=()'],
    ['server', 'nginx/1.24.0'],
  ]);
  const res = analyzeSecurityHeaders(map);
  assert.equal(res.strictTransportSecurity.strong, true);
  assert.equal(res.xFrameOptions.present, true);
  assert.equal(res.informationLeakage.exposesDetailedVersion, true);
});

test('compliance text normalization strips volatile dates and detects certs + AI clauses', () => {
  const textA = stripHtmlToNormalizedText('<p>Updated January 5, 2026. We are SOC 2 and ISO 27001 certified.</p>');
  const textB = stripHtmlToNormalizedText('<p>Updated December 22, 2026. We are SOC 2 and ISO 27001 certified.</p>');
  assert.equal(textA, textB);

  const certs = detectCertifications(textA);
  assert.deepEqual(certs, ['SOC 2', 'ISO 27001']);

  const optOut = detectAiTrainingClauses('We never train our AI models on customer data.');
  assert.equal(optOut.signal, 'no_training_or_opt_out');

  const trains = detectAiTrainingClauses('We may use your data to train our machine learning models.');
  assert.equal(trains.signal, 'trains_on_data_flagged');
});

test('computeTrustScore and generateEvidenceMarkdown produce valid grades and reports', () => {
  const mockInput = {
    tls: { reachable: true, authorized: true, protocol: 'TLSv1.3', issuer: 'DigiCert', daysUntilExpiry: 120, isExpired: false, expiringSoon: false },
    http: {
      reachable: true,
      httpsRedirectEnforced: true,
      cookies: { totalSet: 0, insecureCount: 0 },
      headers: {
        strictTransportSecurity: { present: true, strong: true },
        contentSecurityPolicy: { present: true },
        xContentTypeOptions: { present: true, valid: true },
        xFrameOptions: { present: true },
        referrerPolicy: { present: true },
        permissionsPolicy: { present: true },
        crossOriginOpenerPolicy: { present: true },
        informationLeakage: { exposesDetailedVersion: false },
      },
    },
    dns: {
      dmarc: { present: true, policy: 'reject', strength: 'strong' },
      spf: { present: true, allQualifier: 'hardfail (-all)', strength: 'strong', exceedsRfc7208Limit: false },
      caa: { present: true },
      mtaSts: true,
      tlsRpt: true,
      mx: { provider: 'Google Workspace' },
    },
    compliance: {
      securityTxt: { present: true, expired: false },
      trustCenter: { found: true, url: 'https://trust.example.com', platform: 'Vanta' },
      statusPage: { found: true, url: 'https://status.example.com' },
      certificationsClaimed: ['SOC 2', 'GDPR'],
      aiGovernance: { signal: 'no_training_or_opt_out' },
      policies: {
        privacy: { found: true, contentHash: 'abc123' },
        terms: { found: true, contentHash: 'def456' },
        subprocessorsOrDpa: { found: true, contentHash: 'ghi789' },
      },
    },
  };

  const score = computeTrustScore(mockInput);
  assert.equal(score.totalScore, 100);
  assert.equal(score.grade, 'A+');
  assert.equal(score.riskTier, 'LOW');

  const md = generateEvidenceMarkdown({
    domain: 'example.com',
    auditedAt: '2026-12-22T00:00:00.000Z',
    postureHash: 'deadbeef',
    score,
    ...mockInput,
  });
  assert.ok(md.includes('Vendor Trust & Compliance Evidence Pack'));
  assert.ok(md.includes('100 / 100'));
});

test('diffSnapshots detects policy hash and DMARC regressions', () => {
  const prev = {
    domain: 'acme.io',
    auditedAt: '2026-12-01T00:00:00Z',
    score: { totalScore: 90, grade: 'A' },
    dns: { dmarc: { policy: 'reject' }, spf: { allQualifier: 'hardfail (-all)' } },
    tls: { protocol: 'TLSv1.3', issuer: 'Let\'s Encrypt' },
    compliance: {
      aiGovernance: { signal: 'no_training_or_opt_out' },
      policies: { privacy: { contentHash: 'aaa111' }, terms: { contentHash: 'bbb222' }, subprocessorsOrDpa: { contentHash: null } },
    },
  };
  const curr = {
    ...prev,
    auditedAt: '2026-12-22T00:00:00Z',
    score: { totalScore: 76, grade: 'B' },
    dns: { dmarc: { policy: 'none' }, spf: { allQualifier: 'hardfail (-all)' } },
    compliance: {
      aiGovernance: { signal: 'trains_on_data_flagged' },
      policies: { privacy: { contentHash: 'zzz999' }, terms: { contentHash: 'bbb222' }, subprocessorsOrDpa: { contentHash: null } },
    },
  };
  const diff = diffSnapshots(prev, curr);
  assert.equal(diff.hasChanges, true);
  assert.equal(diff.severity, 'HIGH');
  assert.equal(diff.changes.length, 4);
});

test('verifyPolarWebhookSignature validates genuine HMAC-SHA256 signatures and rejects tampering', () => {
  const secretRaw = crypto.randomBytes(32);
  const secret = `whsec_${secretRaw.toString('base64')}`;
  const rawBody = JSON.stringify({ type: 'subscription.active', data: { customer_id: 'cust_1' } });
  const headers = {
    'webhook-id': 'msg_123',
    'webhook-timestamp': '1734890000',
  };
  const sig = crypto
    .createHmac('sha256', secretRaw)
    .update(`${headers['webhook-id']}.${headers['webhook-timestamp']}.${rawBody}`)
    .digest('base64');
  headers['webhook-signature'] = `v1,${sig}`;

  assert.equal(verifyPolarWebhookSignature(rawBody, headers, secret), true);
  assert.equal(verifyPolarWebhookSignature(rawBody + ' ', headers, secret), false);
});
