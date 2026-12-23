import crypto from 'node:crypto';

const USER_AGENT = 'TrustPulse-Auditor/1.0 (+https://trustpulse.dev)';

async function quickFetch(url, timeoutMs = 5500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'user-agent': USER_AGENT,
        accept: 'text/html,text/plain;q=0.9,*/*;q=0.8',
      },
    });
    if (!res.ok) return null;
    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    if (!contentType.includes('text/') && !contentType.includes('html') && !contentType.includes('json') && !contentType.includes('xml')) {
      return null;
    }
    const text = await res.text();
    return { url: res.url, status: res.status, text: text.slice(0, 120000) };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export function stripHtmlToNormalizedText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    // Strip volatile timestamps/dates/copyright years so policy diff hashes avoid false alarms
    .replace(/\b(20\d{2}[-/]\d{1,2}[-/]\d{1,2})\b/g, '[DATE]')
    .replace(/\b(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+20\d{2}\b/gi, '[DATE]')
    .replace(/\s+/g, ' ')
    .trim();
}

export function fingerprintText(text) {
  return crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

export function extractLinksFromHtml(html, baseUrl) {
  const links = new Set();
  const hrefRegex = /href\s*=\s*["']([^"'#]+)["']/gi;
  let match;
  while ((match = hrefRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1].trim(), baseUrl).href;
      if (resolved.startsWith('http://') || resolved.startsWith('https://')) {
        links.add(resolved);
      }
    } catch {
      // ignore invalid URLs
    }
  }
  return Array.from(links);
}

function detectTrustPlatform(text, url) {
  const combined = `${url} ${text}`.toLowerCase();
  if (combined.includes('vanta.com') || combined.includes('app.vanta.com')) return 'Vanta';
  if (combined.includes('drata.com') || combined.includes('app.drata.com')) return 'Drata';
  if (combined.includes('safebase.io') || combined.includes('safebase.')) return 'SafeBase';
  if (combined.includes('secureframe.com')) return 'Secureframe';
  if (combined.includes('whistic.com')) return 'Whistic';
  if (combined.includes('sprinto.com')) return 'Sprinto';
  if (combined.includes('trustcloud.ai')) return 'TrustCloud';
  if (combined.includes('conveyor.com')) return 'Conveyor';
  if (combined.includes('onetrust.com')) return 'OneTrust';
  return null;
}

export function detectCertifications(text) {
  const certs = [];
  if (/\bsoc\s*2\b/i.test(text)) certs.push('SOC 2');
  if (/\biso\s*\/?\s*iec\s*27001\b|\biso\s*27001\b/i.test(text)) certs.push('ISO 27001');
  if (/\biso\s*\/?\s*iec\s*42001\b|\biso\s*42001\b/i.test(text)) certs.push('ISO 42001 (AI)');
  if (/\bgdpr\b/i.test(text)) certs.push('GDPR');
  if (/\bhipaa\b/i.test(text)) certs.push('HIPAA');
  if (/\bpci[\s-]*dss\b/i.test(text)) certs.push('PCI-DSS');
  if (/\bfedramp\b/i.test(text)) certs.push('FedRAMP');
  if (/\bccpa\b|\bcpra\b/i.test(text)) certs.push('CCPA/CPRA');
  return certs;
}

export function detectAiTrainingClauses(text) {
  const lower = text.toLowerCase();
  const mentionsAi = /\b(artificial intelligence|machine learning|generative ai|ai model|llm|train(?:ing)?\s+(?:our\s+)?(?:ai|ml|models?))\b/i.test(lower);
  const optOutMentioned = /\b(do not (?:use|train)|never train|will not train|opt[\s-]*out of (?:ai|model) training|not used to train)\b/i.test(lower);
  const optInOrTrainingClaimed = /\b(may use (?:your )?(?:data|content) to train|train (?:and improve )?(?:our )?(?:ai|machine learning|models))\b/i.test(lower);

  let signal = 'not_mentioned';
  if (optOutMentioned) signal = 'no_training_or_opt_out';
  else if (optInOrTrainingClaimed) signal = 'trains_on_data_flagged';
  else if (mentionsAi) signal = 'ai_mentioned_review_recommended';

  return {
    mentionsAi,
    optOutMentioned,
    optInOrTrainingClaimed,
    signal,
  };
}

function parseSecurityTxt(raw) {
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const contacts = [];
  let expires = null;
  let encryption = null;
  let policy = null;

  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key === 'contact') contacts.push(val);
    else if (key === 'expires') expires = val;
    else if (key === 'encryption') encryption = val;
    else if (key === 'policy') policy = val;
  }

  let expired = false;
  if (expires) {
    const expDate = new Date(expires);
    if (!Number.isNaN(expDate.getTime())) {
      expired = expDate.getTime() < Date.now();
    }
  }

  return {
    present: contacts.length > 0,
    contacts: contacts.slice(0, 5),
    expires,
    expired,
    hasEncryption: Boolean(encryption),
    hasPolicy: Boolean(policy),
  };
}

function findMatchingLink(links, patterns) {
  for (const pattern of patterns) {
    const found = links.find((href) => pattern.test(href));
    if (found) return found;
  }
  return null;
}

export async function auditCompliance(domain, homepageHtml = '', finalUrl = `https://${domain}/`) {
  const base = `https://${domain}`;
  const discoveredLinks = homepageHtml ? extractLinksFromHtml(homepageHtml, finalUrl) : [];

  // Candidate URLs from homepage links + standard fallback paths
  const privacyUrl = findMatchingLink(discoveredLinks, [/\/privacy/i, /privacy-policy/i]) || `${base}/privacy`;
  const termsUrl = findMatchingLink(discoveredLinks, [/\/terms/i, /terms-of-service/i, /\/tos\b/i]) || `${base}/terms`;
  const securityUrl = findMatchingLink(discoveredLinks, [/trust\./i, /\/trust\b/i, /\/security\b/i, /security\./i]) || `${base}/security`;
  const subprocessorUrl = findMatchingLink(discoveredLinks, [/subprocessor/i, /sub-processor/i, /\/dpa\b/i]) || `${base}/subprocessors`;
  const statusUrl = findMatchingLink(discoveredLinks, [/status\./i, /\/status\b/i]) || `https://status.${domain}`;

  const [secTxtRes, trustSubRes, securityRes, privacyRes, termsRes, subprocRes, statusRes] = await Promise.all([
    quickFetch(`${base}/.well-known/security.txt`, 4500),
    quickFetch(`https://trust.${domain}`, 4500),
    quickFetch(securityUrl, 5500),
    quickFetch(privacyUrl, 5500),
    quickFetch(termsUrl, 5500),
    quickFetch(subprocessorUrl, 4500),
    quickFetch(statusUrl, 4500),
  ]);

  const securityTxt = secTxtRes ? parseSecurityTxt(secTxtRes.text) : { present: false, contacts: [], expires: null, expired: false, hasEncryption: false, hasPolicy: false };

  const trustCenterRes = trustSubRes || securityRes;
  const trustPlatform = trustCenterRes ? detectTrustPlatform(trustCenterRes.text, trustCenterRes.url) : null;

  const combinedText = [
    homepageHtml ? stripHtmlToNormalizedText(homepageHtml) : '',
    trustCenterRes ? stripHtmlToNormalizedText(trustCenterRes.text) : '',
    privacyRes ? stripHtmlToNormalizedText(privacyRes.text) : '',
    termsRes ? stripHtmlToNormalizedText(termsRes.text) : '',
  ].join(' ');

  const certifications = detectCertifications(combinedText);

  const privacyText = privacyRes ? stripHtmlToNormalizedText(privacyRes.text) : '';
  const termsText = termsRes ? stripHtmlToNormalizedText(termsRes.text) : '';
  const subprocText = subprocRes ? stripHtmlToNormalizedText(subprocRes.text) : '';

  const aiGovernance = detectAiTrainingClauses(`${privacyText} ${termsText}`);

  return {
    securityTxt,
    trustCenter: {
      found: Boolean(trustCenterRes),
      url: trustCenterRes ? trustCenterRes.url : null,
      platform: trustPlatform,
    },
    statusPage: {
      found: Boolean(statusRes),
      url: statusRes ? statusRes.url : null,
    },
    certificationsClaimed: certifications,
    aiGovernance,
    policies: {
      privacy: privacyRes
        ? { found: true, url: privacyRes.url, contentHash: fingerprintText(privacyText), wordCount: privacyText.split(/\s+/).length }
        : { found: false, url: null, contentHash: null, wordCount: 0 },
      terms: termsRes
        ? { found: true, url: termsRes.url, contentHash: fingerprintText(termsText), wordCount: termsText.split(/\s+/).length }
        : { found: false, url: null, contentHash: null, wordCount: 0 },
      subprocessorsOrDpa: subprocRes
        ? { found: true, url: subprocRes.url, contentHash: fingerprintText(subprocText), wordCount: subprocText.split(/\s+/).length }
        : { found: false, url: null, contentHash: null, wordCount: 0 },
    },
  };
}
