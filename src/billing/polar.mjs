import crypto from 'node:crypto';
import { loadJson, saveJson } from '../core/storage.mjs';

/**
 * Verifies Polar.sh Standard Webhooks signature (HMAC-SHA256).
 * Docs: https://docs.polar.sh/integrate/webhooks/delivery
 */
export function verifyPolarWebhookSignature(rawBody, headers, secret) {
  if (!secret) return false;
  const msgId = headers['webhook-id'];
  const msgTimestamp = headers['webhook-timestamp'];
  const msgSignature = headers['webhook-signature'];
  if (!msgId || !msgTimestamp || !msgSignature) return false;

  const signedContent = `${msgId}.${msgTimestamp}.${rawBody}`;
  const key = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice(6), 'base64')
    : Buffer.from(secret, 'utf8');

  const expected = crypto.createHmac('sha256', key).update(signedContent).digest('base64');
  const signatures = msgSignature.split(' ').map((s) => s.replace(/^v1,/, ''));

  return signatures.some((sig) => {
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

export async function provisionApiKeyForCustomer({ customerId, email, tier = 'pro', subscriptionId = null }) {
  const keys = (await loadJson('billing/api-keys.json', {})) || {};
  const apiKey = `tp_live_${crypto.randomBytes(24).toString('hex')}`;
  keys[apiKey] = {
    customerId,
    email,
    tier,
    subscriptionId,
    active: true,
    monthlyQuota: tier === 'agency' ? 25000 : 5000,
    createdAt: new Date().toISOString(),
  };
  await saveJson('billing/api-keys.json', keys);
  return { apiKey, record: keys[apiKey] };
}

export async function revokeCustomerKeys(customerId) {
  const keys = (await loadJson('billing/api-keys.json', {})) || {};
  let revoked = 0;
  for (const record of Object.values(keys)) {
    if (record.customerId === customerId && record.active) {
      record.active = false;
      record.revokedAt = new Date().toISOString();
      revoked += 1;
    }
  }
  await saveJson('billing/api-keys.json', keys);
  return revoked;
}

export async function validateApiKey(token) {
  if (!token) return null;
  if (process.env.TRUSTPULSE_ADMIN_KEY && token === process.env.TRUSTPULSE_ADMIN_KEY) {
    return { tier: 'admin', active: true, monthlyQuota: Infinity };
  }
  const keys = (await loadJson('billing/api-keys.json', {})) || {};
  const record = keys[token];
  if (record && record.active) return record;
  return null;
}

export async function handlePolarWebhookEvent(event) {
  const type = event?.type;
  const data = event?.data || {};

  if (type === 'subscription.active' || type === 'order.paid') {
    const email = data.customer?.email || data.user?.email || 'unknown@customer.com';
    const customerId = data.customer_id || data.customer?.id || email;
    const productName = (data.product?.name || '').toLowerCase();
    const tier = productName.includes('agency') ? 'agency' : 'pro';
    const provisioned = await provisionApiKeyForCustomer({
      customerId,
      email,
      tier,
      subscriptionId: data.id || null,
    });
    return { action: 'provisioned', tier, customerId, keyPrefix: provisioned.apiKey.slice(0, 14) };
  }

  if (type === 'subscription.revoked' || type === 'subscription.canceled') {
    const customerId = data.customer_id || data.customer?.id;
    const revoked = customerId ? await revokeCustomerKeys(customerId) : 0;
    return { action: 'revoked', revoked };
  }

  return { action: 'ignored', type };
}
