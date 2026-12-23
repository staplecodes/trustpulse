import { auditDomain } from './core/auditor.mjs';

/**
 * Apify Store Entrypoint (Pay-Per-Event + MCP Ready)
 * Uses dynamic import for 'apify' so local standalone usage requires zero external packages,
 * while Apify Cloud container installs 'apify' via Dockerfile.
 */
async function main() {
  const { Actor } = await import('apify');
  await Actor.init();

  const input = (await Actor.getInput()) || {};
  const domains = Array.isArray(input.domains) ? input.domains : [];
  const includeMarkdown = input.includeMarkdown !== false;
  const maxConcurrency = Math.max(1, Math.min(Number(input.concurrency || 4), 10));

  if (domains.length === 0) {
    Actor.log.warning('No domains provided in input.domains. Exiting with 0 billed events.');
    await Actor.exit();
    return;
  }

  Actor.log.info(`Starting TrustPulse audit for ${domains.length} domain(s) (concurrency=${maxConcurrency})`);

  let succeeded = 0;
  let failed = 0;
  const queue = [...domains];

  const workers = Array.from({ length: Math.min(maxConcurrency, queue.length) }, async () => {
    while (queue.length > 0) {
      const target = queue.shift();
      try {
        const report = await auditDomain(target, { includeMarkdown });
        await Actor.pushData(report);

        // CRITICAL PPE RULE: Only charge for successful audits! Never bill on empty/failed runs.
        try {
          await Actor.charge({ eventName: 'domain-audited', count: 1 });
        } catch {
          // Safe fallback when running locally outside Apify PPE billing context
        }
        succeeded += 1;
        Actor.log.info(`Audited ${report.domain} -> Score ${report.score.totalScore} (${report.score.grade})`);
      } catch (err) {
        failed += 1;
        Actor.log.warning(`Skipped ${target} (0 billed): ${err.message}`);
      }
    }
  });

  await Promise.all(workers);
  Actor.log.info(`TrustPulse run complete. Succeeded: ${succeeded}, Failed/Unbilled: ${failed}`);
  await Actor.exit();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
