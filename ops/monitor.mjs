import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDomain } from '../src/core/auditor.mjs';
import { diffSnapshots } from '../src/core/diff.mjs';
import { getLatestSnapshot, saveSnapshot, recordUsageEvent, saveJson } from '../src/core/storage.mjs';
import { sendWebhookAlert } from '../src/core/alerts.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function runMonitor() {
  const watchlistPath = path.join(__dirname, 'watchlist.json');
  const watchlist = JSON.parse(await fs.readFile(watchlistPath, 'utf8'));
  const webhookUrl = process.env.TRUSTPULSE_WEBHOOK_URL || null;

  const summary = {
    runAt: new Date().toISOString(),
    total: watchlist.vendors.length,
    succeeded: 0,
    failed: 0,
    changesDetected: [],
    errors: [],
    benchmarks: [],
  };

  for (const domain of watchlist.vendors) {
    try {
      const report = await auditDomain(domain, { includeMarkdown: false });
      const prev = await getLatestSnapshot(report.domain);
      const diff = diffSnapshots(prev, report);
      await saveSnapshot(report.domain, report);

      summary.succeeded += 1;
      summary.benchmarks.push({
        domain: report.domain,
        score: report.score.totalScore,
        grade: report.score.grade,
        riskTier: report.score.riskTier,
        dmarc: report.dns.dmarc.policy,
        tls: report.tls.protocol,
        aiSignal: report.compliance.aiGovernance.signal,
        durationMs: report.durationMs,
      });

      if (diff.hasChanges) {
        summary.changesDetected.push(diff);
        if (webhookUrl) {
          await sendWebhookAlert(webhookUrl, diff);
        }
      }

      await recordUsageEvent({
        type: 'ops_monitor',
        domain: report.domain,
        score: report.score.totalScore,
        hasChanges: diff.hasChanges,
        durationMs: report.durationMs,
      });
    } catch (err) {
      summary.failed += 1;
      summary.errors.push({ domain, error: err.message });
      await recordUsageEvent({ type: 'ops_monitor_error', domain, error: err.message });
    }
  }

  await saveJson('reports/latest-monitor.json', summary);
  console.log(JSON.stringify(summary, null, 2));
}

runMonitor().catch((err) => {
  console.error(`Monitor failed: ${err.message}`);
  process.exit(1);
});
