export function computeTrustScore({ tls, http, dns, compliance }) {
  const findings = [];

  // 1. Transport & TLS (25 pts)
  let tlsScore = 0;
  if (tls.reachable) {
    if (tls.authorized) tlsScore += 10;
    else findings.push({ severity: 'CRITICAL', pillar: 'TLS', message: `TLS certificate not trusted: ${tls.authorizationError || 'unknown error'}` });

    if (tls.protocol === 'TLSv1.3') tlsScore += 8;
    else if (tls.protocol === 'TLSv1.2') tlsScore += 6;
    else findings.push({ severity: 'HIGH', pillar: 'TLS', message: `Outdated TLS protocol detected (${tls.protocol || 'unknown'}). Upgrade to TLS 1.3.` });

    if (!tls.isExpired && !tls.expiringSoon) tlsScore += 4;
    else if (tls.expiringSoon) {
      tlsScore += 2;
      findings.push({ severity: 'MEDIUM', pillar: 'TLS', message: `TLS certificate expires in ${tls.daysUntilExpiry} days.` });
    } else if (tls.isExpired) {
      findings.push({ severity: 'CRITICAL', pillar: 'TLS', message: 'TLS certificate is expired.' });
    }

    if (http.httpsRedirectEnforced === true || http.httpsRedirectEnforced === null) tlsScore += 3;
    else findings.push({ severity: 'MEDIUM', pillar: 'TLS', message: 'HTTP port 80 does not enforce a 301/302 redirect to HTTPS.' });
  } else {
    findings.push({ severity: 'CRITICAL', pillar: 'TLS', message: `HTTPS/TLS port 443 unreachable (${tls.error || 'connection failed'}).` });
  }

  // 2. HTTP Security Headers (25 pts)
  let headersScore = 0;
  if (http.reachable && http.headers) {
    const h = http.headers;
    if (h.strictTransportSecurity.strong) headersScore += 6;
    else if (h.strictTransportSecurity.present) {
      headersScore += 3;
      findings.push({ severity: 'LOW', pillar: 'Headers', message: 'HSTS header present but max-age is below 6 months (15768000s).' });
    } else {
      findings.push({ severity: 'HIGH', pillar: 'Headers', message: 'Missing Strict-Transport-Security (HSTS) header.' });
    }

    if (h.contentSecurityPolicy.present) headersScore += 6;
    else findings.push({ severity: 'MEDIUM', pillar: 'Headers', message: 'Missing Content-Security-Policy (CSP) header.' });

    if (h.xContentTypeOptions.valid) headersScore += 4;
    else findings.push({ severity: 'LOW', pillar: 'Headers', message: 'Missing X-Content-Type-Options: nosniff header.' });

    if (h.xFrameOptions.present) headersScore += 3;
    else findings.push({ severity: 'MEDIUM', pillar: 'Headers', message: 'Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors).' });

    if (h.referrerPolicy.present) headersScore += 3;
    else findings.push({ severity: 'LOW', pillar: 'Headers', message: 'Missing Referrer-Policy header.' });

    if (h.permissionsPolicy.present || h.crossOriginOpenerPolicy.present) headersScore += 3;
    else findings.push({ severity: 'LOW', pillar: 'Headers', message: 'Missing Permissions-Policy / Cross-Origin-Opener-Policy headers.' });

    if (h.informationLeakage.exposesDetailedVersion) {
      headersScore = Math.max(0, headersScore - 2);
      findings.push({ severity: 'LOW', pillar: 'Headers', message: 'Response exposes detailed Server or X-Powered-By version headers.' });
    }

    if (http.cookies.insecureCount > 0) {
      headersScore = Math.max(0, headersScore - 2);
      findings.push({ severity: 'MEDIUM', pillar: 'Headers', message: `${http.cookies.insecureCount} cookie(s) missing Secure or SameSite attributes.` });
    }
  } else {
    findings.push({ severity: 'HIGH', pillar: 'Headers', message: `HTTPS endpoint unreachable (${http.error || 'failed'}).` });
  }

  // 3. Email & DNS Authentication (25 pts)
  let dnsScore = 0;
  if (dns.dmarc.strength === 'strong') dnsScore += 10;
  else if (dns.dmarc.strength === 'moderate') {
    dnsScore += 6;
    findings.push({ severity: 'LOW', pillar: 'DNS', message: `DMARC policy is '${dns.dmarc.policy}'. Consider upgrading to p=reject (pct=100).` });
  } else if (dns.dmarc.present) {
    dnsScore += 3;
    findings.push({ severity: 'MEDIUM', pillar: 'DNS', message: 'DMARC record is in monitoring mode (p=none) and does not block spoofed email.' });
  } else {
    findings.push({ severity: 'HIGH', pillar: 'DNS', message: 'Missing DMARC record (_dmarc). Domain is vulnerable to email spoofing.' });
  }

  if (dns.spf.strength === 'strong') dnsScore += 8;
  else if (dns.spf.strength === 'moderate') {
    dnsScore += 6;
  } else if (dns.spf.present) {
    dnsScore += 2;
    findings.push({ severity: 'MEDIUM', pillar: 'DNS', message: `Weak SPF policy (${dns.spf.allQualifier}).` });
  } else {
    findings.push({ severity: 'HIGH', pillar: 'DNS', message: 'Missing SPF TXT record.' });
  }

  if (dns.spf.exceedsRfc7208Limit) {
    dnsScore = Math.max(0, dnsScore - 3);
    findings.push({ severity: 'MEDIUM', pillar: 'DNS', message: `SPF has ${dns.spf.lookupMechanisms} DNS lookup mechanisms (exceeds RFC 7208 limit of 10).` });
  }

  if (dns.caa.present) dnsScore += 4;
  else findings.push({ severity: 'LOW', pillar: 'DNS', message: 'No DNS CAA record found to restrict certificate issuance.' });

  if (dns.mtaSts || dns.tlsRpt) dnsScore += 3;

  // 4. Governance & Compliance Transparency (25 pts)
  let complianceScore = 0;
  if (compliance.securityTxt.present && !compliance.securityTxt.expired) complianceScore += 6;
  else if (compliance.securityTxt.present && compliance.securityTxt.expired) {
    complianceScore += 3;
    findings.push({ severity: 'LOW', pillar: 'Compliance', message: 'RFC 9116 /.well-known/security.txt exists but its Expires timestamp has passed.' });
  } else {
    findings.push({ severity: 'LOW', pillar: 'Compliance', message: 'Missing /.well-known/security.txt (RFC 9116) vulnerability disclosure file.' });
  }

  if (compliance.trustCenter.found) complianceScore += 6;
  else findings.push({ severity: 'LOW', pillar: 'Compliance', message: 'No public Trust Center or /security page discovered.' });

  if (compliance.policies.privacy.found) complianceScore += 5;
  else findings.push({ severity: 'MEDIUM', pillar: 'Compliance', message: 'No public Privacy Policy URL discovered.' });

  if (compliance.policies.terms.found) complianceScore += 4;
  if (compliance.policies.subprocessorsOrDpa.found || compliance.statusPage.found) complianceScore += 4;

  if (compliance.aiGovernance.signal === 'trains_on_data_flagged') {
    findings.push({ severity: 'MEDIUM', pillar: 'AI Governance', message: 'Legal policy contains language suggesting customer data may be used to train AI/ML models. Manual review recommended.' });
  }

  const totalScore = Math.min(100, tlsScore + headersScore + dnsScore + complianceScore);

  let grade = 'F';
  if (totalScore >= 93) grade = 'A+';
  else if (totalScore >= 85) grade = 'A';
  else if (totalScore >= 75) grade = 'B';
  else if (totalScore >= 60) grade = 'C';
  else if (totalScore >= 45) grade = 'D';

  let riskTier = 'HIGH';
  if (totalScore >= 85) riskTier = 'LOW';
  else if (totalScore >= 70) riskTier = 'MODERATE';
  else if (totalScore >= 50) riskTier = 'ELEVATED';

  return {
    totalScore,
    grade,
    riskTier,
    pillars: {
      transportTls: { score: tlsScore, max: 25 },
      httpHeaders: { score: headersScore, max: 25 },
      emailDnsAuth: { score: dnsScore, max: 25 },
      governanceCompliance: { score: complianceScore, max: 25 },
    },
    findings,
  };
}

export function generateEvidenceMarkdown(report) {
  const lines = [
    `# Vendor Trust & Compliance Evidence Pack: \`${report.domain}\``,
    '',
    `- **Audited At (UTC):** ${report.auditedAt}`,
    `- **Trust Score:** **${report.score.totalScore} / 100** (Grade **${report.score.grade}** — Risk Tier: **${report.score.riskTier}**)`,
    `- **Posture Fingerprint:** \`${report.postureHash}\``,
    '',
    '## Pillar Breakdown',
    '',
    '| Pillar | Score | Max |',
    '|---|---:|---:|',
    `| Transport & TLS | ${report.score.pillars.transportTls.score} | 25 |`,
    `| HTTP Security Headers | ${report.score.pillars.httpHeaders.score} | 25 |`,
    `| Email & DNS Authentication | ${report.score.pillars.emailDnsAuth.score} | 25 |`,
    `| Governance & Compliance | ${report.score.pillars.governanceCompliance.score} | 25 |`,
    '',
    '## Key Technical Evidence',
    '',
    `- **TLS Protocol / Issuer:** ${report.tls.protocol || 'N/A'} / ${report.tls.issuer || 'N/A'} (Expires in ${report.tls.daysUntilExpiry ?? 'N/A'} days)`,
    `- **DMARC Policy:** \`${report.dns.dmarc.policy}\` | **SPF:** \`${report.dns.spf.allQualifier}\` | **Email Provider:** ${report.dns.mx.provider}`,
    `- **Trust Center:** ${report.compliance.trustCenter.found ? `${report.compliance.trustCenter.url}${report.compliance.trustCenter.platform ? ` (${report.compliance.trustCenter.platform})` : ''}` : 'Not discovered'}`,
    `- **Claimed Certifications:** ${report.compliance.certificationsClaimed.length ? report.compliance.certificationsClaimed.join(', ') : 'None detected on public pages'}`,
    `- **AI Training Clause Signal:** \`${report.compliance.aiGovernance.signal}\``,
    `- **Policy Hashes (Change Tracking):** Privacy=\`${report.compliance.policies.privacy.contentHash || 'N/A'}\`, Terms=\`${report.compliance.policies.terms.contentHash || 'N/A'}\`, DPA/Subprocessors=\`${report.compliance.policies.subprocessorsOrDpa.contentHash || 'N/A'}\``,
    '',
    '## Prioritized Findings & Remediation',
    '',
  ];

  if (report.score.findings.length === 0) {
    lines.push('- No critical or medium security/compliance gaps detected.');
  } else {
    for (const f of report.score.findings) {
      lines.push(`- **[${f.severity}] (${f.pillar}):** ${f.message}`);
    }
  }

  lines.push('', '---', '*Generated automatically by TrustPulse (https://trustpulse.dev) for TPRM / SOC 2 vendor review documentation.*');
  return lines.join('\n');
}
