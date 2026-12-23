import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../../data');

async function ensureDir(dir) {
  await fs.mkdir(dir, { recursive: true });
}

export async function loadJson(relPath, fallback = null) {
  const fullPath = path.join(DATA_DIR, relPath);
  try {
    const raw = await fs.readFile(fullPath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export async function saveJson(relPath, data) {
  const fullPath = path.join(DATA_DIR, relPath);
  await ensureDir(path.dirname(fullPath));
  await fs.writeFile(fullPath, JSON.stringify(data, null, 2), 'utf8');
  return fullPath;
}

export async function getLatestSnapshot(domain) {
  return loadJson(`snapshots/${domain}.json`, null);
}

export async function saveSnapshot(domain, report) {
  return saveJson(`snapshots/${domain}.json`, report);
}

export async function recordUsageEvent(event) {
  const log = (await loadJson('telemetry/usage-log.json', [])) || [];
  log.push({
    timestamp: new Date().toISOString(),
    ...event,
  });
  // Keep latest 5,000 events bounded
  const trimmed = log.slice(-5000);
  await saveJson('telemetry/usage-log.json', trimmed);
}
