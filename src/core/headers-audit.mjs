const USER_AGENT = 'TrustPulse-Auditor/1.0 (+https://trustpulse.dev)';

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const start = Date.now();
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'user-agent': USER_AGENT,
        accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
        ...(options.headers || {}),
      },
    });
    const latencyMs = Date.now() - start;
    return { res, latencyMs };
  } finally {
    clearTimeout(timer);
  }
}

export function analyzeSecurityHeaders(headersMap) {
  const get = (name) => headersMap.get(name.toLowerCase()) || null;

  const hsts = get('strict-transport-security');
  const csp = get('content-security-policy');
  const xcto = get('x-content-type-options');
  const xfo = get('x-frame-options');
  const referrer = get('referrer-policy');
  const permissions = get('permissions-policy');
  const coop = get('cross-origin-opener-policy');
  const server = get('server');
  const poweredBy = get('x-powered-by');

  const hstsMaxAgeMatch = hsts ? hsts.match(/max-age=(\d+)/i) : null;
  const hstsMaxAge = hstsMaxAgeMatch ? Number(hstsMaxAgeMatch[1]) : 0;

  return {
    strictTransportSecurity: {
      present: Boolean(hsts),
      value: hsts,
      strong: hstsMaxAge >= 15768000, // >= 6 months
      includesSubDomains: Boolean(hsts && /includesubdomains/i.test(hsts)),
      preload: Boolean(hsts && /preload/i.test(hsts)),
    },
    contentSecurityPolicy: {
      present: Boolean(csp),
      hasUnsafeInline: Boolean(csp && /unsafe-inline/i.test(csp)),
      hasFrameAncestors: Boolean(csp && /frame-ancestors/i.test(csp)),
    },
    xContentTypeOptions: {
      present: Boolean(xcto),
      valid: Boolean(xcto && xcto.toLowerCase().includes('nosniff')),
    },
    xFrameOptions: {
      present: Boolean(xfo) || Boolean(csp && /frame-ancestors/i.test(csp)),
      value: xfo || (csp && /frame-ancestors/i.test(csp) ? 'CSP frame-ancestors' : null),
    },
    referrerPolicy: {
      present: Boolean(referrer),
      value: referrer,
    },
    permissionsPolicy: {
      present: Boolean(permissions),
    },
    crossOriginOpenerPolicy: {
      present: Boolean(coop),
      value: coop,
    },
    informationLeakage: {
      serverHeader: server,
      xPoweredBy: poweredBy,
      exposesDetailedVersion: Boolean(
        (server && /\d+\.\d+/.test(server)) || (poweredBy && poweredBy.length > 0)
      ),
    },
  };
}

export async function auditHttpHeaders(domain) {
  let httpsRedirectEnforced = false;
  try {
    const { res: httpRes } = await fetchWithTimeout(`http://${domain}/`, { redirect: 'manual' }, 5000);
    const loc = httpRes.headers.get('location') || '';
    if (httpRes.status >= 300 && httpRes.status < 400 && loc.toLowerCase().startsWith('https://')) {
      httpsRedirectEnforced = true;
    }
  } catch {
    // Some domains close port 80 completely (which is acceptable if HTTPS works)
    httpsRedirectEnforced = null;
  }

  try {
    const { res, latencyMs } = await fetchWithTimeout(`https://${domain}/`, { redirect: 'follow' }, 8000);
    const html = await res.text();
    const headersMap = new Map();
    for (const [k, v] of res.headers.entries()) {
      headersMap.set(k.toLowerCase(), v);
    }

    const analyzed = analyzeSecurityHeaders(headersMap);

    // Cookie hygiene check
    const rawCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);

    const insecureCookies = rawCookies.filter(
      (c) => !/;\s*secure/i.test(c) || !/;\s*samesite=/i.test(c)
    ).length;

    return {
      reachable: true,
      finalUrl: res.url,
      statusCode: res.status,
      latencyMs,
      httpsRedirectEnforced,
      headers: analyzed,
      cookies: {
        totalSet: rawCookies.length,
        insecureCount: insecureCookies,
      },
      homepageHtml: html.slice(0, 150000), // cap memory for downstream link discovery
    };
  } catch (err) {
    return {
      reachable: false,
      error: err.name === 'AbortError' ? 'HTTP_TIMEOUT' : err.message,
      httpsRedirectEnforced,
      headers: null,
      cookies: { totalSet: 0, insecureCount: 0 },
      homepageHtml: '',
    };
  }
}
