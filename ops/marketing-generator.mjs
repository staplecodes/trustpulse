import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadJson } from '../src/core/storage.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, '../data/reports/marketing-drafts.md');

async function generateMarketingAndSupportDrafts() {
  const monitor = await loadJson('reports/latest-monitor.json', null);
  const benchmarks = monitor?.benchmarks || [];

  const avgScore = benchmarks.length
    ? Math.round(benchmarks.reduce((acc, b) => acc + b.score, 0) / benchmarks.length)
    : 'N/A';

  const tableRows = benchmarks.length
    ? benchmarks.map((b) => `| ${b.domain} | ${b.score}/100 (${b.grade}) | ${b.dmarc} | ${b.tls} | ${b.aiSignal} |`).join('\n')
    : '| (Run `npm run ops:monitor` first) | - | - | - | - |';

  const content = `# TrustPulse Weekly Content & Support Drafts

*Generated: ${new Date().toISOString()} — Review before posting manually. Never spam.*

## 1. Educational Benchmark Post (LinkedIn / X / r/SaaS / r/cybersecurity)

**Headline:** We audited ${benchmarks.length} major B2B SaaS vendors' public security & AI-policy posture (Avg Score: ${avgScore}/100)

| Vendor | Trust Score | DMARC | TLS | AI Training Policy Signal |
|---|---|---|---|---|
${tableRows}

**Draft Copy:**
> If you're a lean SaaS team going through SOC 2 or vetting new subprocessors, checking TLS, OWASP headers, DMARC/SPF, Trust Centers, and AI training clauses manually takes hours.
>
> We built **TrustPulse** — a lightweight open-source + API/MCP tool that audits any vendor domain in ~2 seconds and exports a Markdown SOC 2 evidence pack.
>
> Free to try via CLI, MCP (Claude/Cursor), or REST API. Feedback welcome!

---

## 2. Customer Support Draft Templates

### Template A: "Why did my domain lose points on DMARC/SPF?"
> Hi there,
> TrustPulse evaluates live DNS TXT records against RFC 7208 (SPF) and RFC 7489 (DMARC). Full points require \`p=reject\` with \`pct=100\` on \`_dmarc.<domain>\` and \`-all\` (hardfail) with <= 10 DNS lookup mechanisms on your SPF record. Upgrading from \`p=none\` to \`p=quarantine\` or \`p=reject\` prevents spoofing of your domain.

### Template B: "How does Pay-Per-Event billing work on Apify?"
> You are only billed \`$0.015\` when a vendor domain is successfully audited and written to the dataset. If a domain is unreachable or invalid, TrustPulse skips billing (\`$0.00\` charged).

### Template C: "How do I get my Pro API key after subscribing on Polar.sh?"
> Polar.sh automatically triggers our webhook upon payment confirmation and provisions your \`tp_live_...\` Bearer API key with 5,000 monthly audits (Pro) or 25,000 monthly audits (Agency).
`;

  await fs.mkdir(path.dirname(OUT_PATH), { recursive: true });
  await fs.writeFile(OUT_PATH, content, 'utf8');
  console.log(`Saved marketing & support drafts to ${OUT_PATH}`);
}

generateMarketingAndSupportDrafts().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
