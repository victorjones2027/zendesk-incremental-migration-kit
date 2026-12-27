# zendesk-incremental-migration-kit

Zero-dependency **Node 22 TypeScript** static auditor and **first-party OAuth 2.0** migration skeleton generator for **Zendesk's overlapping 2027 API cutovers**:

1. **Incremental APIs third-party block (`2027-01-19`)** — Rollout began `2026-12-02` (paused `2026-12-17`–`2027-01-04`) and enforces **HTTP `403`** on `/api/v2/incremental/*` for third-party developers on **`2027-01-19`**. Customer-owned **first-party OAuth clients remain exempt**, and admins can apply a temporary **60-day extension**. ([Official announcement](https://support.zendesk.com/hc/en-us/articles/11275429993498-Announcing-end-of-availability-of-Incremental-APIs-for-third-party-developers))
2. **Legacy API Token shutdown (`2027-04-30`)** — Existing accounts have been **blocked from creating new API tokens since `2026-10-27`**, and **all remaining API tokens (`email/token`) stop working permanently on `2027-04-30`**. ([Managing API token access](https://support.zendesk.com/hc/en-us/articles/4408889192858-Managing-API-token-access-to-the-Zendesk-API))
3. **OAuth refresh-token expiration & rotation (`2027-04-01`)** — Existing local/customer OAuth clients must enforce expiring access tokens and single-use `refresh_token` rotation. ([OAuth refresh token announcement](https://support.zendesk.com/hc/en-us/articles/9182123625370-Announcing-support-for-OAuth-refresh-token-grant-type-and-OAuth-access-and-refresh-token-expirations))

> **Why fix both together instead of clicking the 60-day extension?** The extension only buys two months against `2027-01-19` — it does **not** postpone the `2027-04-30` API token shutdown or give you back the ability to rotate broken tokens (disabled since `2026-10-27`). Moving straight to a **customer-owned first-party OAuth 2.0 client** with cursor pagination solves both deadlines in one PR.

## What This Toolkit Does

- **Offline Multi-Language Static Auditor (`audit`)**: Scans `*.ts`, `*.tsx`, `*.js`, `*.jsx`, `*.mjs`, `*.cjs`, `*.py`, `*.rb`, `*.go`, `*.php`, `*.java`, `*.cs`, `*.json`, `*.yml`, and `*.yaml` for:
  - `/api/v2/incremental/*` endpoints (`tickets`, `tickets/cursor`, `ticket_events`, `ticket_metric_events`, `users`, `users/cursor`, `organizations`, `sample`, `routing`, etc.), classified into **cursor**, **time-based**, **sample**, and **routing** variants
  - Legacy `email/token` Basic Auth construction, `ZENDESK_API_TOKEN` / `ZENDESK_TOKEN` env vars, and multi-language SDK token options (JS/TS, Python, Ruby, Go, PHP, Java, C#)
  - Existing OAuth status (`/oauth/authorizations/new`, `/oauth/tokens`, `grant_type`, `Bearer` headers, and deprecated `/api/v2/oauth/tokens`)
  - **Automatic secret redaction**: plaintext tokens, Basic/Bearer blobs, JWTs, inline `email/token:secret`, and OAuth client secrets never appear in JSON/Markdown/text reports or generated files
- **Zero-Secret First-Party OAuth 2.0 Starter Skeleton (`generate` / `migrate`)**:
  - `src/zendesk-oauth-client.ts` — pure Node 22 Fetch API client with `/oauth/authorizations/new` URL builder (optional PKCE S256), `authorization_code` + `client_credentials` token exchange, **single-use `refresh_token` rotation with promise coalescing**, pluggable `TokenStore`, `Retry-After` + exponential backoff on `429`/transient errors, actionable `403` diagnostics, and `fetchIncrementalTicketsCursor()` pagination helper
  - `.env.example` — zero-secret placeholders (`ZENDESK_SUBDOMAIN`, `ZENDESK_OAUTH_CLIENT_ID`, `ZENDESK_OAUTH_CLIENT_SECRET`, `ZENDESK_OAUTH_REDIRECT_URI`, `ZENDESK_OAUTH_SCOPES`)
  - `MIGRATION.md` — 4-step runbook: (1) first-party exemption vs. 60-day extension, (2) creating the OAuth client & replacing `email/token`, (3) dual-run canary cutover & rollback checklist populated from your audit findings, (4) legacy API token cleanup & revocation

## Quick Start

Requires **Node.js `>=22.6.0`** (zero runtime dependencies; native TypeScript stripping).

```bash
git clone https://github.com/victorjones2027/zendesk-incremental-migration-kit.git
cd zendesk-incremental-migration-kit

# 1. Audit a local repo (text, markdown, or json)
node --experimental-strip-types bin/zendesk-migrate.ts audit --input ./examples/sample-zendesk-app --format markdown

# 2. Fail CI (exit code 2) if any BLOCKER finding exists
node --experimental-strip-types bin/zendesk-migrate.ts audit --input ./path/to/repo --format json --fail-on-blocker --out ./audit.json

# 3. Run full audit + generate zero-secret first-party OAuth 2.0 starter skeleton
node --experimental-strip-types bin/zendesk-migrate.ts migrate --input ./examples/sample-zendesk-app --out ./out/my-migration

# 4. Run the test suite
npm test
```

## Example Output

From running `audit --input examples/sample-zendesk-app --format text`:

```text
zendesk-incremental-migration-kit v1.0.0
Deadlines: Incremental 3rd-party HTTP 403 = 2027-01-19 | API Tokens new creation blocked = 2026-10-27 | OAuth refresh mandatory = 2027-04-01 | API Tokens hard shutdown = 2027-04-30
Project: sample-zendesk-app | Files scanned: 3 (skipped: 0)
Risk: CRITICAL (100/100) | Findings: 12 (BLOCKER: 5, WARN: 7, INFO: 0)
Incremental hits: 6 (cursor: 1, time-based: 3, sample: 1, routing: 1)
API Token / Basic Auth hits: 6 | Hardcoded secrets redacted: 0 (total redactions: 0)
OAuth migration status: NOT_STARTED
```

## Done-For-You Migration PR (Fixed Price, Async)

If you would rather have a clean, tested pull request landed well before **`2027-01-19`** and **`2027-04-30`** without sitting through scoping calls, I offer **100% async, fixed-price** migration PRs (zero video interviews):

| Scope | What You Get | Fixed Price | Checkout |
| --- | --- | --- | --- |
| **Production Setup Pack & Priority Support** | Deployment checklist, config review & same-day async Q&A | **$49** | [Pay via Creem →](https://www.creem.io/product/prod_wruZuMHHoLCgZgMmSAb58) |
| **Done-For-You Migration Sprint (Async PR)** | Adapter wiring, automated tests & rollback runbook (72h) | **$149** | [Pay via Creem →](https://www.creem.io/product/prod_5aRRJnZCU4jIUqDwNRQKH) |
| **API Token -> First-Party OAuth** | Replace `email/token` auth with customer-owned OAuth 2.0 + single-use `refresh_token` rotation + tests | **$200–$260** | Email invoice |
| **Incremental Exemption + OAuth** | Wire existing cursor incremental sync behind first-party OAuth + remove legacy API token auth | **$250–$320** | Email invoice |
| **Full Dual-Deadline Migration PR** | Time-based -> `/cursor.json` pagination + first-party OAuth + `429`/`403` backoff + cutover & rollback checklist | **$280–$350** | Email invoice |

- **Payment:** Creem Instant Checkout (cards / Apple Pay / Google Pay), Payoneer, Upwork Direct Contracts, or PayPal Invoice.
- **Contact:** `victorjones2027@gmail.com`

## License

MIT — see [LICENSE](./LICENSE).
