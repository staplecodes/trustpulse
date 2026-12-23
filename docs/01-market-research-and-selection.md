# Phase 1 & 2: Market Research & Business Selection Report

**Prepared for:** Independent Founder (Computer Science Student, Algeria)  
**Starting Budget:** $0  
**Target Revenue:** International USD/EUR recurring & usage-based revenue  
**Date:** December 2026

---

## 1. Critical Constraint Analysis: Payment Accessibility from Algeria

Before evaluating any business model, payout eligibility from Algeria must be verified. Many online businesses fail for Algerian founders because payment rails reject local residency or require a foreign LLC (which violates the $0 budget constraint).

| Platform / Payment Rail | Supports Algeria Directly? | Payout Method | Platform Fees | Minimum Payout | Verdict |
|---|---|---|---|---|---|
| **Polar.sh** (Merchant of Record) | **Yes** (Stripe Connect Express) | Direct to Algerian bank account | Starter: $0/mo + 5% + $0.50 (+1.5% intl card); Payout: $2/active mo + 0.25% + $0.25 + up to 1% FX | $10 | **Best MoR for micro-SaaS / API / license keys** (handles global VAT/sales tax, no LLC needed) |
| **Apify Store** (Actor & MCP Marketplace) | **Yes** (KYC with national ID) | SWIFT Bank Transfer (EUR/USD *compte devises*) or PayPal | 20% marketplace commission (creator keeps 80% net of platform compute) | $100 (SWIFT) / $20 (PayPal) | **Best zero-cost distribution + hosting + AI Agent MCP billing** |
| **RapidAPI** | Partial (PayPal only) | PayPal only (no bank wire/Payoneer) | 25% marketplace fee + ~2% PayPal payout fee | Varies | High friction in Algeria due to PayPal-only payouts + requires self-hosted server |
| **Lemon Squeezy** | Winding down | Closed new merchant sign-ups (transitioning to Stripe) | N/A | N/A | **Not viable for new accounts** |
| **Paddle** | **No** | Requires foreign entity (US LLC / UK LTD) | 5% + $0.50 | $100 | **Blocked on $0 budget** |
| **Gumroad** | **No** | Algeria excluded from bank payouts & PayPal Connect | 10% + processing | $10 | **Blocked** |
| **Stripe Direct** | **No** | Not supported in Algeria | N/A | N/A | **Blocked** |

**Strategic Takeaway:** A **dual-channel monetization stack** combining **Apify Store (Pay-Per-Event + MCP)** and **Polar.sh (Direct Micro-SaaS Subscriptions & API Keys)** gives an Algerian founder $0 startup cost, global tax compliance (MoR), zero-cost marketplace discovery, and legally verified local payout paths.

---

## 2. Phase 2: 10-Opportunity Comparative Scoring Matrix

Scoring scale: **1 (worst) to 10 (best)**. For Competition, 10 = low competition / strong differentiation. For Startup Cost, 10 = $0 upfront & $0 free-tier operating cost.  
**Weighted Total** = Demand (20%) + Competition/Edge (15%) + Startup Cost (15%) + Automation (15%) + Monetization (15%) + Algeria Payouts (20%).

| # | Opportunity | Category | Demand | Comp. / Edge | Startup Cost | Automation | Monetization | Algeria Payouts | **Weighted Score** |
|---|---|---|---|---|---|---|---|---|---|
| **1** | **TrustPulse: Continuous Vendor Trust, Security & Policy Change Intelligence** (Apify PPE + MCP + Polar.sh Micro-SaaS) | Micro-SaaS + AI Agent/MCP + Data Service | 9 | 8 | 10 | 9 | 9 | 10 | **9.20** |
| **2** | **Open-Source Supply-Chain & License Auditor** (Apify + GitHub Action + Polar.sh) | Software / DevSecOps | 8 | 6 | 10 | 9 | 7 | 10 | **8.40** |
| **3** | **Lightweight SOC 2 Evidence Collector** (GitHub/Vercel/AWS integrations + Polar.sh) | Micro-SaaS | 9 | 7 | 9 | 8 | 9 | 9 | **8.55** |
| **4** | **Multi-ATS Jobs Scraper** (Greenhouse/Lever/Ashby on Apify Store) | Automation Marketplace | 8 | 4 | 10 | 9 | 7 | 9 | **7.85** |
| **5** | **White-Label Notion/Airtable Client Portal** (Micro-SaaS + Polar.sh) | Micro-SaaS | 8 | 5 | 8 | 7 | 8 | 9 | **7.65** |
| **6** | **SaaS Affiliate Comparison & Review Site** | Affiliate Website | 7 | 3 | 9 | 6 | 6 | 7 | **6.40** |
| **7** | **B2B Data Enrichment API on RapidAPI** | API Marketplace | 8 | 5 | 7 | 8 | 7 | 5 | **6.65** |
| **8** | **Automated Programmatic SEO / Niche Content Site** | Automated Niche Website | 5 | 2 | 8 | 8 | 4 | 6 | **5.50** |
| **9** | **B2B Lead Scraping (Google Maps / LinkedIn)** | Data Service | 9 | 2 | 5 | 6 | 7 | 8 | **6.35** |
| **10** | **Developer Templates / Notion Kits on Gumroad** | Digital Products | 6 | 3 | 10 | 8 | 5 | 1 | **5.15** |

---

## 3. Selected Business: **TrustPulse**

### Why TrustPulse Wins (Evidence-Based Decision)

1. **Real, Urgent B2B Pain:** B2B startups, agencies, MSPs, and Third-Party Risk Management (TPRM) teams must continuously verify vendor security posture (TLS, OWASP HTTP security headers, SPF/DMARC/CAA/MTA-STS email auth, RFC 9116 `security.txt`) AND track vendor legal/compliance changes (Trust Centers, SOC 2/ISO/GDPR/HIPAA claims, Subprocessors, Privacy Policy, Terms of Service, AI-training clauses, and Status pages). Enterprise TPRM tools (SecurityScorecard, Bitsight, UpGuard, Vanta) cost **$10,000–$25,000+/year**, while existing Apify scrapers are stateless one-shot JSON dumpers that do not generate audit-ready compliance evidence packs or continuous diffs.
2. **Zero Paid Proxies & Zero Fragility:** Unlike LinkedIn/Google Maps scrapers (which break weekly and burn residential proxy budgets), TrustPulse uses **RFC-standardized protocols** (DNS TXT/MX/CAA records, TLS handshakes, HTTP headers, `/.well-known/security.txt`, public legal/trust URLs). It runs in <256MB RAM with zero browser overhead and near-100% gross margin.
3. **Dual-Channel Distribution & Monetization (100% Algeria-Compatible):**
   - **Channel A — Apify Store (Pay-Per-Event + MCP Server):** Zero hosting cost, immediate access to Apify's buyer marketplace and AI agents (Claude, ChatGPT, n8n, Make, Clay) calling the tool via MCP. Charges only for successful audits ($0 on unreachable domains).
   - **Channel B — Direct Micro-SaaS API, CLI & Dashboard (Polar.sh Merchant of Record):** Recurring USD subscriptions ($0 Free / $29 Pro / $79 Agency) with continuous scheduled monitoring, SHA-256 policy & posture diffing, Slack/Discord webhook alerts, and exportable SOC 2 / TPRM Markdown & HTML Compliance Evidence Reports.
4. **High Autonomous Operations Potential:** Monitoring, diff detection, health checks, competitor tracking, usage analytics, ledger tracking, and weekly founder reports can all be automated via scheduled GitHub Actions / Node cron scripts at **$0/month**.

> **Honesty & Risk Disclosure:** No revenue or profitability is guaranteed. Traction depends on publishing the Actor to Apify Store, deploying the free-tier API/landing page, and distributing to target B2B communities (r/cybersecurity, r/SaaS, r/msp, IndieHackers, DevSecOps newsletters, MCP directories). All unit economics and pricing models are hypotheses to be validated with real users.
