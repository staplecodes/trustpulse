import dns from 'node:dns/promises';

const DNS_TIMEOUT_MS = 5000;

function withTimeout(promise, ms = DNS_TIMEOUT_MS) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('DNS_TIMEOUT')), ms)),
  ]);
}

async function dohQuery(name, type) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DNS_TIMEOUT_MS);
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const res = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      signal: controller.signal,
    });
    if (!res.ok) return [];
    const json = await res.json();
    return Array.isArray(json.Answer) ? json.Answer : [];
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function safeResolveTxt(host) {
  try {
    const records = await withTimeout(dns.resolveTxt(host));
    if (records.length > 0) return records.map((chunks) => chunks.join(''));
  } catch {
    // Fall back to DNS-over-HTTPS
  }
  const answers = await dohQuery(host, 'TXT');
  return answers
    .filter((a) => a.type === 16 && typeof a.data === 'string')
    .map((a) => a.data.replace(/^"|"$/g, '').replace(/"\s+"/g, ''));
}

async function safeResolveMx(host) {
  try {
    const records = await withTimeout(dns.resolveMx(host));
    if (records.length > 0) return records;
  } catch {
    // Fall back to DNS-over-HTTPS
  }
  const answers = await dohQuery(host, 'MX');
  return answers
    .filter((a) => a.type === 15 && typeof a.data === 'string')
    .map((a) => {
      const [prio, ...rest] = a.data.trim().split(/\s+/);
      return { priority: Number(prio) || 10, exchange: rest.join('').replace(/\.$/, '') };
    });
}

async function safeResolveCaa(host) {
  try {
    const records = await withTimeout(dns.resolveCaa(host));
    if (records.length > 0) return records;
  } catch {
    // Fall back to DNS-over-HTTPS
  }
  const answers = await dohQuery(host, 'CAA');
  return answers
    .filter((a) => a.type === 257 && typeof a.data === 'string')
    .map((a) => ({ issue: a.data.replace(/^\d+\s+\w+\s+/, '').replace(/^"|"$/g, '') }));
}

function detectEmailProvider(mxRecords) {
  const joined = mxRecords.map((r) => r.exchange.toLowerCase()).join(' ');
  if (!joined) return 'None / Unconfigured';
  if (joined.includes('google.com') || joined.includes('googlemail.com')) return 'Google Workspace';
  if (joined.includes('outlook.com') || joined.includes('protection.outlook.com')) return 'Microsoft 365';
  if (joined.includes('pphosted.com')) return 'Proofpoint';
  if (joined.includes('mimecast.com')) return 'Mimecast';
  if (joined.includes('protonmail.ch')) return 'Proton Mail';
  if (joined.includes('messagingengine.com')) return 'Fastmail';
  if (joined.includes('zoho.')) return 'Zoho Mail';
  if (joined.includes('amazonses.com')) return 'Amazon SES';
  if (joined.includes('mailgun.org')) return 'Mailgun';
  if (joined.includes('cloudflare.net')) return 'Cloudflare Email Routing';
  return mxRecords[0].exchange;
}

export function parseSpf(txtRecords) {
  const spfRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=spf1'));
  if (!spfRecord) {
    return {
      present: false,
      record: null,
      allQualifier: 'missing',
      lookupMechanisms: 0,
      exceedsRfc7208Limit: false,
      strength: 'none',
    };
  }

  const tokens = spfRecord.trim().split(/\s+/);
  let allQualifier = 'none';
  let lookupMechanisms = 0;

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === '-all') allQualifier = 'hardfail (-all)';
    else if (lower === '~all') allQualifier = 'softfail (~all)';
    else if (lower === '?all') allQualifier = 'neutral (?all)';
    else if (lower === '+all' || lower === 'all') allQualifier = 'pass-all (+all - insecure)';

    if (
      lower.startsWith('include:') ||
      lower.startsWith('redirect=') ||
      lower.startsWith('a') && (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) ||
      lower.startsWith('mx') && (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) ||
      lower.startsWith('ptr') ||
      lower.startsWith('exists:')
    ) {
      lookupMechanisms += 1;
    }
  }

  let strength = 'weak';
  if (allQualifier === 'hardfail (-all)') strength = 'strong';
  else if (allQualifier === 'softfail (~all)') strength = 'moderate';
  else if (allQualifier.startsWith('pass-all')) strength = 'critical';

  return {
    present: true,
    record: spfRecord,
    allQualifier,
    lookupMechanisms,
    exceedsRfc7208Limit: lookupMechanisms > 10,
    strength,
  };
}

export function parseDmarc(txtRecords) {
  const dmarcRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=dmarc1'));
  if (!dmarcRecord) {
    return {
      present: false,
      record: null,
      policy: 'missing',
      subdomainPolicy: null,
      pct: null,
      hasReporting: false,
      strength: 'none',
    };
  }

  const tags = {};
  for (const part of dmarcRecord.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k && rest.length) {
      tags[k.toLowerCase()] = rest.join('=').trim();
    }
  }

  const policy = (tags.p || 'none').toLowerCase();
  const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
  const pct = tags.pct ? Number(tags.pct) : 100;
  const hasReporting = Boolean(tags.rua || tags.ruf);

  let strength = 'weak';
  if (policy === 'reject' && pct >= 100) strength = 'strong';
  else if (policy === 'quarantine' || (policy === 'reject' && pct < 100)) strength = 'moderate';

  return {
    present: true,
    record: dmarcRecord,
    policy,
    subdomainPolicy,
    pct,
    hasReporting,
    strength,
  };
}

export async function auditDns(domain) {
  const [rootTxt, dmarcTxt, mxRecords, caaRecords, mtaStsTxt, tlsRptTxt, bimiTxt] = await Promise.all([
    safeResolveTxt(domain),
    safeResolveTxt(`_dmarc.${domain}`),
    safeResolveMx(domain),
    safeResolveCaa(domain),
    safeResolveTxt(`_mta-sts.${domain}`),
    safeResolveTxt(`_smtp._tls.${domain}`),
    safeResolveTxt(`default._bimi.${domain}`),
  ]);

  const spf = parseSpf(rootTxt);
  const dmarc = parseDmarc(dmarcTxt);
  const mtaSts = mtaStsTxt.some((r) => r.toLowerCase().startsWith('v=stsv1'));
  const tlsRpt = tlsRptTxt.some((r) => r.toLowerCase().startsWith('v=tlsrptv1'));
  const bimi = bimiTxt.some((r) => r.toLowerCase().startsWith('v=bimi1'));

  return {
    domain,
    spf,
    dmarc,
    mx: {
      count: mxRecords.length,
      provider: detectEmailProvider(mxRecords),
      records: mxRecords.sort((a, b) => a.priority - b.priority).slice(0, 5),
    },
    caa: {
      present: caaRecords.length > 0,
      count: caaRecords.length,
      issuers: caaRecords.map((r) => r.issue || r.issuewild || r.iodef).filter(Boolean).slice(0, 5),
    },
    mtaSts,
    tlsRpt,
    bimi,
  };
}
