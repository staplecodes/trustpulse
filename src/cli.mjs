#!/usr/bin/env node
import { auditDomain, auditBatch } from './core/auditor.mjs';
import { diffSnapshots } from './core/diff.mjs';
import { getLatestSnapshot, saveSnapshot } from './core/storage.mjs';
import { sendWebhookAlert } from './core/alerts.mjs';

const args = process.argv.slice(2);
const command = args[0];

function printHelp() {
  console.log(`TrustPulse CLI v1.0.0 — Autonomous Vendor Trust & Compliance Auditor

Usage:
  node src/cli.mjs audit <domain> [--markdown | --json]
  node src/cli.mjs watch <domain1> [domain2 ...] [--webhook <url>]
  node src/cli.mjs batch <domain1> <domain2> ...
`);
}

async function run() {
  if (!command || command === '--help' || command === '-h') {
    printHelp();
    process.exit(0);
  }

  if (command === 'audit') {
    const domain = args[1];
    if (!domain) {
      console.error('Error: Please provide a domain. Example: node src/cli.mjs audit stripe.com');
      process.exit(1);
    }
    const wantMarkdown = args.includes('--markdown');
    const report = await auditDomain(domain, { includeMarkdown: true });
    if (wantMarkdown) {
      console.log(report.evidenceMarkdown);
    } else {
      console.log(JSON.stringify(report, null, 2));
    }
    return;
  }

  if (command === 'watch') {
    const webhookIdx = args.indexOf('--webhook');
    const webhookUrl = webhookIdx !== -1 ? args[webhookIdx + 1] : process.env.TRUSTPULSE_WEBHOOK_URL;
    const domains = args.slice(1).filter((a, idx) => a !== '--webhook' && idx !== webhookIdx);
    if (!domains.length) {
      console.error('Error: Provide at least one domain to watch.');
      process.exit(1);
    }
    for (const domain of domains) {
      const report = await auditDomain(domain, { includeMarkdown: false });
      const prev = await getLatestSnapshot(report.domain);
      const diff = diffSnapshots(prev, report);
      await saveSnapshot(report.domain, report);
      if (diff.hasChanges && webhookUrl) {
        await sendWebhookAlert(webhookUrl, diff);
      }
      console.log(JSON.stringify({ domain: report.domain, score: report.score.totalScore, grade: report.score.grade, diff }, null, 2));
    }
    return;
  }

  if (command === 'batch') {
    const domains = args.slice(1);
    if (!domains.length) {
      console.error('Error: Provide domains to audit.');
      process.exit(1);
    }
    const out = await auditBatch(domains, { includeMarkdown: false });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  printHelp();
  process.exit(1);
}

run().catch((err) => {
  console.error(`TrustPulse Error: ${err.message}`);
  process.exit(1);
});
