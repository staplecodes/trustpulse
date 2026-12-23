export function diffSnapshots(previous, current) {
  if (!previous) {
    return {
      domain: current.domain,
      isBaseline: true,
      hasChanges: false,
      severity: 'INFO',
      changes: [],
    };
  }

  const changes = [];

  const scoreDelta = current.score.totalScore - previous.score.totalScore;
  if (scoreDelta !== 0) {
    changes.push({
      field: 'score.totalScore',
      severity: scoreDelta <= -10 ? 'HIGH' : scoreDelta < 0 ? 'MEDIUM' : 'INFO',
      previous: previous.score.totalScore,
      current: current.score.totalScore,
      summary: `Trust Score changed from ${previous.score.totalScore} (${previous.score.grade}) to ${current.score.totalScore} (${current.score.grade})`,
    });
  }

  if (previous.dns?.dmarc?.policy !== current.dns?.dmarc?.policy) {
    changes.push({
      field: 'dns.dmarc.policy',
      severity: current.dns?.dmarc?.policy === 'none' || current.dns?.dmarc?.policy === 'missing' ? 'HIGH' : 'MEDIUM',
      previous: previous.dns?.dmarc?.policy,
      current: current.dns?.dmarc?.policy,
      summary: `DMARC policy changed: ${previous.dns?.dmarc?.policy} -> ${current.dns?.dmarc?.policy}`,
    });
  }

  if (previous.dns?.spf?.allQualifier !== current.dns?.spf?.allQualifier) {
    changes.push({
      field: 'dns.spf.allQualifier',
      severity: 'MEDIUM',
      previous: previous.dns?.spf?.allQualifier,
      current: current.dns?.spf?.allQualifier,
      summary: `SPF policy changed: ${previous.dns?.spf?.allQualifier} -> ${current.dns?.spf?.allQualifier}`,
    });
  }

  if (previous.tls?.issuer !== current.tls?.issuer || previous.tls?.protocol !== current.tls?.protocol) {
    changes.push({
      field: 'tls',
      severity: 'LOW',
      previous: `${previous.tls?.protocol} (${previous.tls?.issuer})`,
      current: `${current.tls?.protocol} (${current.tls?.issuer})`,
      summary: `TLS configuration updated: ${previous.tls?.protocol}/${previous.tls?.issuer} -> ${current.tls?.protocol}/${current.tls?.issuer}`,
    });
  }

  for (const policyKey of ['privacy', 'terms', 'subprocessorsOrDpa']) {
    const prevHash = previous.compliance?.policies?.[policyKey]?.contentHash;
    const currHash = current.compliance?.policies?.[policyKey]?.contentHash;
    if (prevHash && currHash && prevHash !== currHash) {
      changes.push({
        field: `compliance.policies.${policyKey}`,
        severity: 'HIGH',
        previous: prevHash,
        current: currHash,
        summary: `Legal document content changed (${policyKey}): hash ${prevHash} -> ${currHash}`,
      });
    }
  }

  if (previous.compliance?.aiGovernance?.signal !== current.compliance?.aiGovernance?.signal) {
    changes.push({
      field: 'compliance.aiGovernance.signal',
      severity: 'HIGH',
      previous: previous.compliance?.aiGovernance?.signal,
      current: current.compliance?.aiGovernance?.signal,
      summary: `AI training policy signal changed: ${previous.compliance?.aiGovernance?.signal} -> ${current.compliance?.aiGovernance?.signal}`,
    });
  }

  const severities = changes.map((c) => c.severity);
  const highestSeverity = severities.includes('HIGH')
    ? 'HIGH'
    : severities.includes('MEDIUM')
      ? 'MEDIUM'
      : severities.includes('LOW')
        ? 'LOW'
        : 'INFO';

  return {
    domain: current.domain,
    isBaseline: false,
    hasChanges: changes.length > 0,
    severity: highestSeverity,
    comparedAt: current.auditedAt,
    previousAuditedAt: previous.auditedAt,
    changes,
  };
}
