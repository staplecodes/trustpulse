# TrustPulse Weekly Content & Support Drafts

*Generated: 2026-12-22T18:10:39.726Z — Review before posting manually. Never spam.*

## 1. Educational Benchmark Post (LinkedIn / X / r/SaaS / r/cybersecurity)

**Headline:** We audited 5 major B2B SaaS vendors' public security & AI-policy posture (Avg Score: 90/100)

| Vendor | Trust Score | DMARC | TLS | AI Training Policy Signal |
|---|---|---|---|---|
| stripe.com | 95/100 (A+) | reject | TLSv1.3 | ai_mentioned_review_recommended |
| cloudflare.com | 94/100 (A+) | reject | TLSv1.3 | not_mentioned |
| linear.app | 88/100 (A) | reject | TLSv1.3 | ai_mentioned_review_recommended |
| supabase.com | 88/100 (A) | reject | TLSv1.3 | no_training_or_opt_out |
| vercel.com | 86/100 (A) | quarantine | TLSv1.3 | ai_mentioned_review_recommended |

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
> TrustPulse evaluates live DNS TXT records against RFC 7208 (SPF) and RFC 7489 (DMARC). Full points require `p=reject` with `pct=100` on `_dmarc.<domain>` and `-all` (hardfail) with <= 10 DNS lookup mechanisms on your SPF record. Upgrading from `p=none` to `p=quarantine` or `p=reject` prevents spoofing of your domain.

### Template B: "How does Pay-Per-Event billing work on Apify?"
> You are only billed `$0.015` when a vendor domain is successfully audited and written to the dataset. If a domain is unreachable or invalid, TrustPulse skips billing (`$0.00` charged).

### Template C: "How do I get my Pro API key after subscribing on Polar.sh?"
> Polar.sh automatically triggers our webhook upon payment confirmation and provisions your `tp_live_...` Bearer API key with 5,000 monthly audits (Pro) or 25,000 monthly audits (Agency).
