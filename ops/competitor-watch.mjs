import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDomain } from '../src/core/auditor.mjs';
import { saveJson, loadJson } from '../src/core/storage.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function runCompetitorWatch() {
  const watchlist = JSON.parse(await fs.readFile(path.join(__dirname, 'watchlist.json'), 'utf8'));
  const previous = (await loadJson('reports/competitor-watch.json', { competitors: {} })) || { competitors: {} };
  const current = { checkedAt: new Date().toISOString(), competitors: {}, changes: [] };

  for (const domain of watchlist.competitors) {
    try {
      const report = await auditDomain(domain, { includeMarkdown: false });
      const prev = previous.competitors?.[domain];
      const snapshot = {
        score: report.score.totalScore,
        grade: report.score.grade,
        postureHash: report.postureHash,
        privacyHash: report.compliance.policies.privacy.contentHash,
        termsHash: report.compliance.policies.terms.contentHash,
      };
      current.competitors[domain] = snapshot;

      if (prev && prev.postureHash !== snapshot.postureHash) {
        current.changes.push({
          domain,
          previousHash: prev.postureHash,
          currentHash: snapshot.postureHash,
          note: 'Competitor security or legal posture changed; inspect pricing/compliance positioning.',
        });
      }
    } catch (err) {
      current.competitors[domain] = { error: err.message };
    }
  }

  await saveJson('reports/competitor-watch.json', current);
  console.log(JSON.stringify(current, null, 2));
}

runCompetitorWatch().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
