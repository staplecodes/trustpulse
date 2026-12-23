# Phase 4: Monetization, Algeria Payouts & Deployment Plan

All configurations are prepared for **$0 upfront cost** and **100% legal residency compliance from Algeria**. No accounts have been created and nothing has been published yet — execute the steps below only when you approve launch.

---

## Channel 1: Apify Store (Pay-Per-Event + MCP Marketplace)

### Verified Eligibility & Economics (Algeria)
- **Registration & KYC:** Supported for Algerian residents using a legal national ID card.
- **Revenue Share:** Creator keeps **80%** (Apify takes 20% commission; compute costs are minimal because TrustPulse runs in ~64MB RAM with no browser/proxies).
- **Pricing Model:** Pay-Per-Event (`domain-audited` = **$0.015 USD** per successful audit; `$15` per 1,000 domains). Unreachable/invalid domains trigger **0 events** ($0 charged).
- **Payout Methods:**
  - **SWIFT Bank Transfer** (from Czech Republic, SHA shared fees) to an Algerian foreign currency account (*compte devises* EUR/USD) — **$100 minimum threshold**. Wait until balance reaches $250–$500 before withdrawing to minimize intermediary SWIFT fees ($10–$50).
  - **PayPal** — **$20 minimum threshold** (if you hold a verified PayPal account).

### Deployment Commands (When Ready)
```bash
npm install -g apify-cli
apify login
cd C:\Users\2000h\.gemini\antigravity\scratch\trustpulse
apify push
```
Then in **Apify Console → Actor → Monetization**:
1. Select **Pay-Per-Event (PPE)**.
2. Import `.actor/pay_per_event.json` (`domain-audited` @ `$0.015`).
3. Enable **MCP Server** exposure so AI agents can discover and bill per call.
4. Set Actor visibility to **Public** and publish to the Apify Store.

---

## Channel 2: Direct Micro-SaaS Subscriptions via Polar.sh (Merchant of Record)

### Verified Eligibility & Economics (Algeria)
- **Why Polar.sh:** Acts as Merchant of Record (handles global VAT/sales tax and invoicing automatically) and **officially supports Algeria** via Stripe Connect Express without requiring a foreign LLC.
- **Pricing Plan:** Starter Plan = **$0/month** + **5% + $0.50** per transaction (+1.5% for non-US cards).
- **Payouts:** Direct bank payout to Algeria ($10 minimum withdrawal, 7-day settlement hold; Stripe Express pass-through fees: $2/active payout month + 0.25% + $0.25 + up to 1% cross-border FX).

### Pricing Tiers to Create in Polar.sh
1. **TrustPulse Pro — $29/month** (5,000 API audits/mo, batch API, continuous diff webhooks)
2. **TrustPulse Agency — $79/month** (25,000 API audits/mo, white-label evidence packs, priority alerts)

### Webhook Wiring (Automated API Key Provisioning)
1. Deploy TrustPulse API to **Render.com** (free tier via `render.yaml`) or **Fly.io** / **Railway**.
2. In Polar.sh Dashboard → **Settings → Webhooks**, add endpoint:
   `https://<your-render-app>.onrender.com/api/v1/webhooks/polar`
3. Subscribe to events: `subscription.active`, `order.paid`, `subscription.revoked`, `subscription.canceled`.
4. Copy the `whsec_...` secret into your host's `POLAR_WEBHOOK_SECRET` environment variable.
5. Set `POLAR_PRO_CHECKOUT_URL` and `POLAR_AGENCY_CHECKOUT_URL` to your Polar checkout links.

---

## Zero-Cost Hosting & Deployment (Render.com Free Tier)

1. Push this repository to a GitHub repository.
2. In [Render.com](https://render.com), click **New → Blueprint** and connect the GitHub repo.
3. Render automatically reads `render.yaml` and deploys the live API + Interactive Dashboard at `$0/month` with automatic HTTPS.
