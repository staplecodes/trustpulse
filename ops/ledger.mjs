import { loadJson, saveJson } from '../src/core/storage.mjs';

const LEDGER_PATH = 'finance/ledger.json';

export async function getLedger() {
  return (await loadJson(LEDGER_PATH, { currency: 'USD', entries: [] })) || { currency: 'USD', entries: [] };
}

export function estimatePlatformFee(channel, grossUsd) {
  if (channel === 'apify') return Number((grossUsd * 0.20).toFixed(2));
  if (channel === 'polar') return Number((grossUsd * 0.05 + 0.50).toFixed(2));
  return 0;
}

export async function addLedgerEntry({ type, channel, amountUsd, description }) {
  const ledger = await getLedger();
  const feeUsd = type === 'revenue' ? estimatePlatformFee(channel, amountUsd) : 0;
  const entry = {
    id: `tx_${Date.now()}`,
    timestamp: new Date().toISOString(),
    type, // 'revenue' | 'expense'
    channel, // 'apify' | 'polar' | 'infra' | 'other'
    grossUsd: Number(amountUsd),
    estimatedFeeUsd: feeUsd,
    netUsd: type === 'revenue' ? Number((amountUsd - feeUsd).toFixed(2)) : -Number(amountUsd),
    description,
  };
  ledger.entries.push(entry);
  await saveJson(LEDGER_PATH, ledger);
  return entry;
}

export async function summarizeLedger() {
  const ledger = await getLedger();
  let grossRevenue = 0;
  let estimatedFees = 0;
  let expenses = 0;

  for (const e of ledger.entries) {
    if (e.type === 'revenue') {
      grossRevenue += e.grossUsd;
      estimatedFees += e.estimatedFeeUsd;
    } else if (e.type === 'expense') {
      expenses += e.grossUsd;
    }
  }

  return {
    currency: 'USD',
    transactionCount: ledger.entries.length,
    grossRevenueUsd: Number(grossRevenue.toFixed(2)),
    estimatedPlatformFeesUsd: Number(estimatedFees.toFixed(2)),
    expensesUsd: Number(expenses.toFixed(2)),
    netProfitUsd: Number((grossRevenue - estimatedFees - expenses).toFixed(2)),
  };
}
