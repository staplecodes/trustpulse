export async function sendWebhookAlert(webhookUrl, diffResult) {
  if (!webhookUrl || !diffResult?.hasChanges) return { sent: false, reason: 'no_changes_or_url' };

  const isDiscord = webhookUrl.includes('discord.com/api/webhooks');
  const lines = diffResult.changes.map((c) => `• [${c.severity}] ${c.summary}`).join('\n');
  const title = `TrustPulse Alert (${diffResult.severity}): ${diffResult.domain}`;

  const payload = isDiscord
    ? { content: `**${title}**\n${lines}` }
    : {
        text: `*${title}*\n${lines}`,
        domain: diffResult.domain,
        severity: diffResult.severity,
        changes: diffResult.changes,
        comparedAt: diffResult.comparedAt,
      };

  const res = await fetch(webhookUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });

  return { sent: res.ok, status: res.status };
}
