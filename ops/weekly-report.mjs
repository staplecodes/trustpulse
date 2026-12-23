import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadJson } from '../src/core/storage.mjs';
import { summarizeLedger } from './ledger.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_PATH = path.resolve(__dirname, '../data/reports/weekly-report.md');

async function generateWeeklyReport() {
  const monitor = await loadJson('reports/latest-monitor.json', null);
  const competitors = await loadJson('reports/competitor-watch.json', null);
  const usageLog = (await loadJson('telemetry/usage-log.json', [])) || [];
  const finance = await summarizeLedger();

  const totalApiAudits = usageLog.filter((e) => e.type === 'api_audit').length;
  const totalErrors = usageLog.filter((e) => e.type.includes('error')).length;
  const errorRate = totalApiAudits + totalErrors > 0
    ? ((totalErrors / (totalApiAudits + totalErrors)) * 100).toFixed(1)
    : '0.0';

  const recommendations = [];
  if (finance.grossRevenueUsd === 0) {
    recommendations.push('Distribution Priority: Publish the Apify Actor (`apify push`) and deploy the free Render.com landing page to begin real-user validation.');
  }
  if (Number(errorRate) > 10) {
    recommendations.push(`Reliability Alert: Error rate is ${errorRate}%. Inspect recent failed domains in data/telemetry/usage-log.json.`);
  }
  if ((monitor?.changesDetected?.length || 0) > 0) {
    recommendations.push(`Content Opportunity: ${monitor.changesDetected.length} vendor posture/policy change(s) detected this cycle — use in educational benchmark post.`);
  }
  if (finance.netProfitUsd >= 200) {
    recommendations.push('Expansion Signal: Net profit exceeded $200 — justified to build a companion GitHub Action for CI/CD vendor compliance checks.');
  } else {
    recommendations.push('Focus Discipline: Do not build a second product until TrustPulse validates recurring paying customers.');
  }

  const md = `# TrustPulse Weekly Autonomous Operations Report

**Generated (UTC):** ${new Date().toISOString()}

## 1. Financial Summary (Verified Ledger)
- **Gross Revenue:** $${finance.grossRevenueUsd.toFixed(2)} USD
- **Estimated Platform Fees (Apify/Polar):** $${finance.estimatedPlatformFeesUsd.toFixed(2)} USD
- **Operating Expenses:** $${finance.expensesUsd.toFixed(2)} USD
- **Net Profit:** $${finance.netProfitUsd.toFixed(2)} USD
- **Transactions Recorded:** ${finance.transactionCount}

## 2. Product Telemetry & Health
- **API Audits Logged:** ${totalApiAudits}
- **Errors Detected:** ${totalErrors} (Error Rate: ${errorRate}%)
- **Latest Watchlist Run:** ${monitor ? `${monitor.succeeded}/${monitor.total} succeeded at ${monitor.runAt}` : 'Not run yet'}
- **Vendor Changes Detected:** ${monitor?.changesDetected?.length ?? 0}

## 3. Competitor Watch
- **Last Checked:** ${competitors?.checkedAt || 'Not run yet'}
- **Competitor Changes Flagged:** ${competitors?.changes?.length ?? 0}

## 4. Automated Recommendations
${recommendations.map((r) => `- ${r}`).join('\n')}
`;

  await fs.mkdir(path.dirname(REPORT_PATH), { recursive: true });
  await fs.writeFile(REPORT_PATH, md, 'utf8');
  console.log(md);
}

generateWeeklyReport().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
