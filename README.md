# TrustPulse

**Autonomous B2B Vendor Trust, Security Posture & Compliance Policy Change Intelligence.**

TrustPulse audits any public B2B vendor domain in ~2 seconds using zero headless browsers and zero paid proxies. It verifies **TLS**, **OWASP HTTP Security Headers**, **SPF/DMARC/CAA/MTA-STS** (with automatic DNS-over-HTTPS fallback), **RFC 9116 `security.txt`**, **Trust Centers** (Vanta, Drata, SafeBase, Secureframe, etc.), **Privacy/Terms/DPA/Subprocessor policy hashes**, and **AI model training clauses** — outputting a deterministic 0–100 Trust Score and an audit-ready **SOC 2 / TPRM Markdown Evidence Pack**.

---

## Features

- **4-Pillar Deterministic Audit Engine** (`src/core/`): Pure Node.js 20+ ESM, zero runtime dependencies, built-in SSRF protection.
- **Continuous Diffing & Alerts** (`src/core/diff.mjs`, `src/core/alerts.mjs`): Tracks posture & legal document SHA-256 fingerprints over time (stripping volatile dates to eliminate false positives) and notifies Slack/Discord webhooks on real regressions.
- **4 Distribution Channels from One Codebase:**
  1. **Web Dashboard & REST API** (`src/server.mjs` + `public/index.html`)
  2. **CLI Tool** (`src/cli.mjs`)
  3. **MCP Server for AI Agents** (`src/mcp-server.mjs`)
  4. **Apify Store Pay-Per-Event Actor** (`src/apify-main.mjs` + `.actor/`)
- **Algeria-Accessible Monetization:** Native **Polar.sh** webhook signature verification & API key provisioning (`src/billing/polar.mjs`) + **Apify Store** Pay-Per-Event billing.
- **Autonomous Business Operations** (`ops/` + `.github/workflows/`): Automated daily watchlist monitoring, financial ledger tracking, competitor watch, marketing draft generation, and weekly founder reports.

---

## Quick Start

Requires **Node.js 20+**. Zero `npm install` required for local execution!

```bash
# 1. Run automated tests
node --test tests/core.test.mjs

# 2. Audit any vendor domain via CLI (Markdown SOC 2 evidence pack)
node src/cli.mjs audit stripe.com --markdown

# 3. Audit and track changes over time
node src/cli.mjs watch stripe.com cloudflare.com linear.app

# 4. Start the REST API & Interactive Web Dashboard
node src/server.mjs
# Open http://localhost:3000
```

---

## REST API Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Health check and uptime telemetry |
| `GET` | `/api/v1/audit?domain=stripe.com` | Free (10/hr) or Bearer Key | Full 4-pillar audit + Markdown evidence pack |
| `POST` | `/api/v1/batch` | Bearer Key (Pro/Agency) | Concurrent batch audit of up to 50 domains |
| `POST` | `/api/v1/webhooks/polar` | Polar HMAC-SHA256 | Automatic API key provisioning & revocation |

---

## MCP Server Configuration (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "trustpulse": {
      "command": "node",
      "args": ["C:/Users/2000h/.gemini/antigravity/scratch/trustpulse/src/mcp-server.mjs"]
    }
  }
}
```

---

## Documentation

- [Market Research & Business Selection](docs/01-market-research-and-selection.md)
- [Branding & Positioning](docs/02-branding-and-positioning.md)
- [Monetization & Algeria Payout Guide](docs/03-monetization-and-deployment.md)
