import type { AuditReport, GeneratedFile, GenerateOptions } from "./types.ts";

function buildOAuthClientTs(): string {
  return `/**
 * Zero-dependency Zendesk first-party OAuth 2.0 client (Node 22+ / Fetch API).
 *
 * Key properties:
 * - Builds standard /oauth/authorizations/new URLs (with optional PKCE S256).
 * - Exchanges authorization codes (or confidential client_credentials) at POST /oauth/tokens.
 * - Handles single-use refresh_token rotation with in-flight promise coalescing so concurrent
 *   requests never burn the same refresh token twice.
 * - Retries HTTP 429 (and optional transient 403/5xx) honoring Retry-After + exponential backoff.
 * - Includes paginated cursor helper for /api/v2/incremental/tickets/cursor.json.
 *
 * IMPORTANT: Contains zero real credentials. Load secrets from environment / secret manager
 * and replace InMemoryTokenStore with an encrypted persistent store in production.
 */

export interface ZendeskOAuthConfig {
  subdomain: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  defaultScopes?: string[];
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  nowImpl?: () => number;
  tokenStore?: TokenStore;
  refreshSkewSeconds?: number;
  maxRetries?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  retryOn403?: boolean;
}

export interface ZendeskTokenSet {
  accessToken: string;
  refreshToken?: string;
  tokenType: string;
  scope?: string;
  expiresAt?: number;
  refreshTokenExpiresAt?: number;
}

export interface TokenStore {
  get(): Promise<ZendeskTokenSet | null>;
  save(tokens: ZendeskTokenSet): Promise<void>;
  clear?(): Promise<void>;
}

export class InMemoryTokenStore implements TokenStore {
  private current: ZendeskTokenSet | null;

  constructor(initial: ZendeskTokenSet | null = null) {
    this.current = initial ? { ...initial } : null;
  }

  async get(): Promise<ZendeskTokenSet | null> {
    return this.current ? { ...this.current } : null;
  }

  async save(tokens: ZendeskTokenSet): Promise<void> {
    this.current = { ...tokens };
  }

  async clear(): Promise<void> {
    this.current = null;
  }
}

export interface AuthorizationUrlOptions {
  state: string;
  scopes?: string[];
  codeChallenge?: string;
  codeChallengeMethod?: "S256";
}

export interface ExchangeCodeOptions {
  code: string;
  scopes?: string[];
  codeVerifier?: string;
}

export interface CursorPage<T = Record<string, unknown>> {
  tickets: T[];
  afterCursor: string | null;
  hasMore: boolean;
  endOfStream: boolean;
  nextUrl: string | null;
}

export interface IncrementalCursorOptions<T = Record<string, unknown>> {
  startTime?: number;
  cursor?: string;
  maxPages?: number;
  perPage?: number;
  include?: string;
  onPage?: (page: CursorPage<T>) => Promise<void> | void;
}

interface RawOAuthTokenResponse {
  access_token?: string;
  refresh_token?: string;
  token_type?: string;
  scope?: string;
  expires_in?: number;
  refresh_token_expires_in?: number;
  error?: string;
  error_description?: string;
}

interface RawIncrementalCursorResponse<T> {
  tickets?: T[];
  end_of_stream?: boolean;
  meta?: {
    has_more?: boolean;
    after_cursor?: string | null;
  };
  links?: {
    next?: string | null;
  };
}

export class ZendeskApiError extends Error {
  readonly status: number;
  readonly body: string;
  readonly endpoint: string;
  readonly retryAfterMs: number | null;
  readonly hint?: string;

  constructor(params: {
    message: string;
    status: number;
    body: string;
    endpoint: string;
    retryAfterMs?: number | null;
    hint?: string;
  }) {
    super(params.hint ? \`\${params.message} (\${params.hint})\` : params.message);
    this.name = "ZendeskApiError";
    this.status = params.status;
    this.body = params.body;
    this.endpoint = params.endpoint;
    this.retryAfterMs = params.retryAfterMs ?? null;
    this.hint = params.hint;
  }
}

export function parseRetryAfterMs(headerValue: string | null, nowMs: number = Date.now()): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.round(seconds * 1000);
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    return Math.max(0, parsedDate - nowMs);
  }
  return null;
}

export function buildAuthorizationUrl(
  config: Pick<ZendeskOAuthConfig, "subdomain" | "clientId" | "redirectUri" | "defaultScopes">,
  options: AuthorizationUrlOptions
): string {
  const scopes = options.scopes ?? config.defaultScopes ?? ["tickets:read", "users:read"];
  const url = new URL(\`https://\${config.subdomain}.zendesk.com/oauth/authorizations/new\`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", config.redirectUri);
  url.searchParams.set("scope", scopes.join(" "));
  url.searchParams.set("state", options.state);
  if (options.codeChallenge) {
    url.searchParams.set("code_challenge", options.codeChallenge);
    url.searchParams.set("code_challenge_method", options.codeChallengeMethod ?? "S256");
  }
  return url.toString();
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class ZendeskOAuthClient {
  private readonly subdomain: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly redirectUri: string;
  private readonly defaultScopes: string[];
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly nowImpl: () => number;
  private readonly tokenStore: TokenStore;
  private readonly refreshSkewMs: number;
  private readonly maxRetries: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly retryOn403: boolean;
  private refreshInFlight: Promise<ZendeskTokenSet> | null = null;

  constructor(config: ZendeskOAuthConfig) {
    if (!config.subdomain || !config.clientId || !config.clientSecret || !config.redirectUri) {
      throw new Error(
        "ZendeskOAuthClient requires subdomain, clientId, clientSecret, and redirectUri."
      );
    }
    this.subdomain = config.subdomain;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.redirectUri = config.redirectUri;
    this.defaultScopes = config.defaultScopes ?? ["tickets:read", "users:read"];
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.sleepImpl = config.sleepImpl ?? defaultSleep;
    this.nowImpl = config.nowImpl ?? Date.now;
    this.tokenStore = config.tokenStore ?? new InMemoryTokenStore();
    this.refreshSkewMs = (config.refreshSkewSeconds ?? 60) * 1000;
    this.maxRetries = config.maxRetries ?? 4;
    this.baseBackoffMs = config.baseBackoffMs ?? 500;
    this.maxBackoffMs = config.maxBackoffMs ?? 30_000;
    this.retryOn403 = config.retryOn403 ?? false;
  }

  private get baseUrl(): string {
    return \`https://\${this.subdomain}.zendesk.com\`;
  }

  getAuthorizationUrl(options: AuthorizationUrlOptions): string {
    return buildAuthorizationUrl(
      {
        subdomain: this.subdomain,
        clientId: this.clientId,
        redirectUri: this.redirectUri,
        defaultScopes: this.defaultScopes,
      },
      options
    );
  }

  async exchangeAuthorizationCode(options: ExchangeCodeOptions): Promise<ZendeskTokenSet> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: options.code,
      client_id: this.clientId,
      client_secret: this.clientSecret,
      redirect_uri: this.redirectUri,
      scope: (options.scopes ?? this.defaultScopes).join(" "),
    });
    if (options.codeVerifier) {
      body.set("code_verifier", options.codeVerifier);
    }
    return this.requestAndPersistToken(body);
  }

  async exchangeClientCredentials(scopes?: string[]): Promise<ZendeskTokenSet> {
    const body = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: this.clientId,
      client_secret: this.clientSecret,
      scope: (scopes ?? this.defaultScopes).join(" "),
    });
    return this.requestAndPersistToken(body);
  }

  async refreshAccessToken(explicitRefreshToken?: string): Promise<ZendeskTokenSet> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const work = (async (): Promise<ZendeskTokenSet> => {
      const stored = await this.tokenStore.get();
      const refreshToken = explicitRefreshToken ?? stored?.refreshToken;
      if (!refreshToken) {
        throw new Error(
          "No refresh_token available. Re-run the first-party OAuth authorization flow."
        );
      }
      const body = new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: this.clientId,
        client_secret: this.clientSecret,
      });
      return this.requestAndPersistToken(body, refreshToken);
    })();

    this.refreshInFlight = work;
    try {
      return await work;
    } finally {
      this.refreshInFlight = null;
    }
  }

  private async requestAndPersistToken(
    formBody: URLSearchParams,
    fallbackRefreshToken?: string
  ): Promise<ZendeskTokenSet> {
    const endpoint = \`\${this.baseUrl}/oauth/tokens\`;
    const response = await this.fetchImpl(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: formBody.toString(),
    });

    const text = await response.text();
    if (!response.ok) {
      throw new ZendeskApiError({
        message: \`OAuth token request failed with HTTP \${response.status}\`,
        status: response.status,
        body: text,
        endpoint,
        retryAfterMs: parseRetryAfterMs(response.headers.get("retry-after"), this.nowImpl()),
        hint:
          response.status === 400 && text.includes("invalid_grant")
            ? "Single-use refresh_token may already be rotated/expired; persist the latest token atomically."
            : undefined,
      });
    }

    const parsed = JSON.parse(text) as RawOAuthTokenResponse;
    if (!parsed.access_token) {
      throw new Error("Zendesk /oauth/tokens response did not include access_token.");
    }

    const now = this.nowImpl();
    const tokenSet: ZendeskTokenSet = {
      accessToken: parsed.access_token,
      // Persist rotated single-use refresh_token immediately when provided.
      refreshToken: parsed.refresh_token ?? fallbackRefreshToken,
      tokenType: parsed.token_type ?? "bearer",
      scope: parsed.scope,
      expiresAt:
        typeof parsed.expires_in === "number" ? now + parsed.expires_in * 1000 : undefined,
      refreshTokenExpiresAt:
        typeof parsed.refresh_token_expires_in === "number"
          ? now + parsed.refresh_token_expires_in * 1000
          : undefined,
    };

    await this.tokenStore.save(tokenSet);
    return tokenSet;
  }

  async getValidAccessToken(): Promise<string> {
    const stored = await this.tokenStore.get();
    if (!stored) {
      throw new Error(
        "TokenStore is empty. Complete authorization_code or client_credentials flow first."
      );
    }
    const isExpiring =
      typeof stored.expiresAt === "number" &&
      this.nowImpl() + this.refreshSkewMs >= stored.expiresAt;

    if (isExpiring && stored.refreshToken) {
      const refreshed = await this.refreshAccessToken(stored.refreshToken);
      return refreshed.accessToken;
    }
    return stored.accessToken;
  }

  private computeBackoffMs(attempt: number, retryAfterMs: number | null): number {
    if (retryAfterMs !== null) {
      return Math.min(this.maxBackoffMs, retryAfterMs);
    }
    const exp = this.baseBackoffMs * 2 ** attempt;
    return Math.min(this.maxBackoffMs, exp);
  }

  async requestJson<T>(pathOrUrl: string, init: RequestInit = {}): Promise<T> {
    const url = pathOrUrl.startsWith("http")
      ? pathOrUrl
      : \`\${this.baseUrl}\${pathOrUrl.startsWith("/") ? "" : "/"}\${pathOrUrl}\`;

    let refreshedOn401 = false;

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      const accessToken = await this.getValidAccessToken();
      const headers = new Headers(init.headers);
      headers.set("Authorization", \`Bearer \${accessToken}\`);
      if (!headers.has("Accept")) {
        headers.set("Accept", "application/json");
      }

      const response = await this.fetchImpl(url, { ...init, headers });

      if (response.ok) {
        return (await response.json()) as T;
      }

      const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"), this.nowImpl());

      if (response.status === 401 && !refreshedOn401) {
        const stored = await this.tokenStore.get();
        if (stored?.refreshToken) {
          refreshedOn401 = true;
          await this.refreshAccessToken(stored.refreshToken);
          continue;
        }
      }

      const shouldRetry429 = response.status === 429 && attempt < this.maxRetries;
      const shouldRetry403 =
        response.status === 403 &&
        attempt < this.maxRetries &&
        (this.retryOn403 || retryAfterMs !== null);
      const shouldRetry5xx =
        response.status >= 500 && response.status < 600 && attempt < this.maxRetries;

      if (shouldRetry429 || shouldRetry403 || shouldRetry5xx) {
        await this.sleepImpl(this.computeBackoffMs(attempt, retryAfterMs));
        continue;
      }

      const body = await response.text();
      const hint =
        response.status === 403
          ? url.includes("/api/v2/incremental/")
            ? "Check that this call uses a customer-owned first-party OAuth client (exempt from the 2027-01-19 third-party block), verify granular scopes, or apply the 60-day admin extension."
            : "Verify granular OAuth scopes and agent permissions for this endpoint."
          : response.status === 429
            ? "Zendesk rate limit exhausted after retries; inspect Retry-After and increase backoff."
            : undefined;

      throw new ZendeskApiError({
        message: \`Zendesk API request failed with HTTP \${response.status}\`,
        status: response.status,
        body,
        endpoint: url,
        retryAfterMs,
        hint,
      });
    }

    throw new Error(\`Exceeded max retries (\${this.maxRetries}) for \${url}\`);
  }

  async fetchIncrementalTicketsCursor<T = Record<string, unknown>>(
    options: IncrementalCursorOptions<T>
  ): Promise<{ items: T[]; lastCursor: string | null; pagesFetched: number }> {
    if (options.cursor === undefined && options.startTime === undefined) {
      throw new Error(
        "fetchIncrementalTicketsCursor requires either startTime (Unix epoch seconds) or cursor."
      );
    }

    const maxPages = options.maxPages ?? 50;
    const items: T[] = [];
    let lastCursor: string | null = options.cursor ?? null;
    let pagesFetched = 0;

    let nextUrl: string | null;
    if (options.cursor) {
      const url = new URL(\`\${this.baseUrl}/api/v2/incremental/tickets/cursor.json\`);
      url.searchParams.set("cursor", options.cursor);
      if (options.perPage) url.searchParams.set("per_page", String(options.perPage));
      if (options.include) url.searchParams.set("include", options.include);
      nextUrl = url.toString();
    } else {
      const url = new URL(\`\${this.baseUrl}/api/v2/incremental/tickets/cursor.json\`);
      url.searchParams.set("start_time", String(options.startTime));
      if (options.perPage) url.searchParams.set("per_page", String(options.perPage));
      if (options.include) url.searchParams.set("include", options.include);
      nextUrl = url.toString();
    }

    while (nextUrl && pagesFetched < maxPages) {
      const payload = await this.requestJson<RawIncrementalCursorResponse<T>>(nextUrl);
      const pageTickets = Array.isArray(payload.tickets) ? payload.tickets : [];
      const afterCursor = payload.meta?.after_cursor ?? null;
      const endOfStream = payload.end_of_stream === true;
      const hasMore = payload.meta?.has_more === true && !endOfStream;

      const page: CursorPage<T> = {
        tickets: pageTickets,
        afterCursor,
        hasMore,
        endOfStream,
        nextUrl: payload.links?.next ?? null,
      };

      items.push(...pageTickets);
      pagesFetched += 1;
      if (afterCursor) lastCursor = afterCursor;

      if (options.onPage) {
        await options.onPage(page);
      }

      if (!hasMore) {
        break;
      }

      if (payload.links?.next) {
        nextUrl = payload.links.next;
      } else if (afterCursor) {
        const next = new URL(\`\${this.baseUrl}/api/v2/incremental/tickets/cursor.json\`);
        next.searchParams.set("cursor", afterCursor);
        if (options.perPage) next.searchParams.set("per_page", String(options.perPage));
        if (options.include) next.searchParams.set("include", options.include);
        nextUrl = next.toString();
      } else {
        break;
      }
    }

    return { items, lastCursor, pagesFetched };
  }
}
`;
}

function buildEnvExample(report: AuditReport, options: GenerateOptions): string {
  const subdomain = options.subdomain ?? report.scan.detectedSubdomains[0] ?? "your-subdomain";
  const redirectUri = options.redirectUri ?? "https://app.example.com/oauth/zendesk/callback";
  const scopes = (options.scopes ?? ["tickets:read", "users:read", "organizations:read"]).join(" ");

  const legacyComment =
    report.scan.detectedEnvVars.length > 0
      ? `# Deprecated legacy env vars detected in audit (remove before 2027-04-30):\n# ${report.scan.detectedEnvVars.join(", ")}\n`
      : `# Legacy ZENDESK_API_TOKEN is blocked for new creation since 2026-10-27 and shuts down 2027-04-30.\n`;

  return `# Zendesk First-Party OAuth 2.0 Configuration (ZERO SECRETS — copy to .env locally)
# Never commit a populated .env file. Store production secrets in a secret manager.

ZENDESK_SUBDOMAIN=${subdomain}
ZENDESK_OAUTH_CLIENT_ID=<SET_ME_CLIENT_ID>
ZENDESK_OAUTH_CLIENT_SECRET=<SET_ME_CLIENT_SECRET>
ZENDESK_OAUTH_REDIRECT_URI=${redirectUri}
ZENDESK_OAUTH_SCOPES="${scopes}"

# Grant flow: authorization_code (recommended for user context) | client_credentials (confidential M2M if enabled)
ZENDESK_GRANT_MODE=authorization_code

# Optional: persist rotated single-use refresh tokens in your encrypted DB / KV / secret store
# ZENDESK_INITIAL_START_TIME=1735689600
# ZENDESK_TOKEN_STORE_BACKEND=postgres

${legacyComment}`;
}

function buildMigrationMd(report: AuditReport): string {
  const { scan, summary } = report;
  const affectedFiles = [...new Set(scan.findings.filter((f) => f.severity !== "INFO").map((f) => f.file))].sort();
  const fileChecklist =
    affectedFiles.length > 0
      ? affectedFiles.map((file) => `- [ ] \`${file}\` — verified on first-party OAuth + cursor pagination`).join("\n")
      : `- [ ] No BLOCKER/WARN files detected during static scan`;

  return `# Zendesk Incremental APIs & API Token Migration Runbook

Generated for **\`${scan.projectName}\`** by \`zendesk-incremental-migration-kit\` v${report.tool.version}.

> **Two overlapping deadlines (plus OAuth refresh rotation):**
> - **\`2026-10-27\`** — Zendesk blocked creation of *new* API tokens across existing accounts.
> - **\`2027-01-19\`** — Zendesk enforces **HTTP 403** on \`/api/v2/incremental/*\` for **third-party developers** (rollout started \`2026-12-02\`, pause \`2026-12-17\`–\`2027-01-04\`). **Customer-owned first-party OAuth clients remain exempt**, and admins can request a temporary **60-day extension**.
> - **\`2027-04-01\`** — Local/customer OAuth clients must enforce token expirations & single-use \`refresh_token\` rotation.
> - **\`2027-04-30\`** — **All remaining API tokens (\`email/token\`) are permanently deactivated.**

Audit snapshot: **${summary.riskLevel} (${summary.riskScore}/100)** — BLOCKER: **${summary.blockerCount}**, WARN: **${summary.warnCount}**, INFO: **${summary.infoCount}**.

---

## Step 1 — Classify First-Party Exemption vs. 60-Day Temporary Extension (\`2027-01-19\`)

Use this decision matrix before writing code:

| Integration Topology | Affected on \`2027-01-19\`? | Recommended Action |
| --- | --- | --- |
| **Internal / single-tenant sync** running under a **customer-owned first-party OAuth client** registered inside the tenant's own Admin Center | **Exempt** (keeps HTTP 200) | Migrate from \`email/token\` to your own first-party OAuth 2.0 client and upgrade time-based calls to \`/cursor.json\` |
| **Third-party / multi-tenant app or Marketplace connector** calling \`/api/v2/incremental/*\` across customer accounts | **Blocked (HTTP 403)** | Request the temporary 60-day extension now, then either move customers to customer-owned OAuth clients or re-architect onto standard list/search/webhook endpoints |
| **Backend script still using \`email/token\`** | **Blocked on \`2027-04-30\`** (new tokens already blocked \`2026-10-27\`) | Replace Basic Auth with first-party OAuth 2.0 immediately so you solve both deadlines in one change |

How to apply the temporary **60-day admin extension** (if needed while migrating a third-party connection):
1. Sign in to Zendesk **Admin Center**.
2. Go to **Apps and integrations > APIs > API Configuration**.
3. Select the affected integration partner from the drop-down and save.
4. Record the 60-day expiry date in your deployment tracker — do **not** treat it as a permanent fix.

---

## Step 2 — Create a First-Party OAuth 2.0 Client & Replace \`email/token\` (\`2027-04-30\`)

1. Open **Admin Center > Apps and integrations > APIs > OAuth clients** and click **Add OAuth client**.
2. Choose client kind **Confidential** (server-side backend / cron / sync worker).
3. Configure the exact \`redirect_uri\` matching \`.env.example\`.
4. Copy \`client_id\` and \`client_secret\` into your secret manager (never commit to Git).
5. Request **granular least-privilege scopes** separated by spaces (avoid blanket \`read write\` where possible):
   - Tickets sync: \`tickets:read\`
   - Users sync: \`users:read\`
   - Organizations sync: \`organizations:read\`
6. Wire \`src/zendesk-oauth-client.ts\`:
   - Replace Basic \`{email}/token:{token}\` headers with \`Authorization: Bearer <access_token>\`.
   - Avoid deprecated \`POST /api/v2/oauth/tokens\`; use \`POST /oauth/tokens\` with \`grant_type=authorization_code\` or \`refresh_token\`.
   - **Critical (\`2027-04-01\`):** Zendesk refresh tokens are **single-use**. Implement an encrypted, atomic \`TokenStore.save()\` so each rotated \`refresh_token\` is persisted immediately before the next worker tick.
   - Replace time-based \`/api/v2/incremental/tickets.json?start_time=...\` with \`fetchIncrementalTicketsCursor()\` targeting \`/api/v2/incremental/tickets/cursor.json\`.

---

## Step 3 — Dual-Run / Canary Cutover & Rollback Checklist

### Affected Files From Audit
${fileChecklist}

### Canary Validation
- [ ] Run first-party OAuth authorization once and verify \`TokenStore\` persists \`access_token\`, \`refresh_token\`, and \`expiresAt\`.
- [ ] Dry-run one cursor sync cycle using \`startTime\` set to 24 hours ago; confirm zero HTTP \`401\` / \`403\` / \`429\` failures.
- [ ] Force a token refresh before cutover; verify the **new** \`refresh_token\` replaces the previous value atomically and no concurrent worker hits \`invalid_grant\`.
- [ ] Compare record counts and ticket IDs between the legacy sync and the OAuth cursor sync over a 24–48 hour dual-run window (deduplicate by record \`id\` + \`updated_at\`).
- [ ] Confirm checkpoint persistence via \`onPage\` so restarts resume from \`meta.after_cursor\` without re-pulling history.
- [ ] Alert on HTTP \`403\` (scope regression / third-party block), \`401\` (refresh failure), and \`429\` spikes.

### Rollback Plan (Valid Only Before \`2027-04-30\`)
1. Toggle feature flag \`ZENDESK_AUTH_MODE=legacy\` to restore the existing active API token temporarily (only valid until \`2027-04-30\`, because deactivated tokens cannot be re-created since \`2026-10-27\`).
2. Keep the cursor checkpoint written by the OAuth run so switching back forward does not miss updates.
3. Inspect Zendesk \`403\` response body and OAuth client scope list before re-enabling cutover.

---

## Step 4 — Legacy API Token Cleanup & Revocation

1. Confirm zero production requests in logs use \`Basic .../token:\` or \`ZENDESK_API_TOKEN\` for at least 7 consecutive days.
2. Rotate/revoke any hardcoded credential flagged by the audit immediately (do not wait until \`2027-04-30\`).
3. Remove \`ZENDESK_API_TOKEN\` / \`ZENDESK_TOKEN\` variables from CI/CD secrets, cloud runtimes, and \`.env\` files.
4. Deactivate and revoke the unused API token in Zendesk Admin Center once cutover is stable.
5. Re-run \`zendesk-migrate audit --fail-on-blocker\` in CI to confirm zero \`BLOCKER\` findings remain.

---

## Official References

- [End of availability of Incremental APIs for third-party developers](${report.tool.references.incrementalSunsetNotice})
- [Zendesk API token deprecation timeline](${report.tool.references.apiTokenDeprecation})
`;
}

export function generateMigrationSkeleton(
  report: AuditReport,
  options: GenerateOptions = {}
): GeneratedFile[] {
  return [
    {
      relativePath: "src/zendesk-oauth-client.ts",
      content: buildOAuthClientTs(),
    },
    {
      relativePath: ".env.example",
      content: buildEnvExample(report, options),
    },
    {
      relativePath: "MIGRATION.md",
      content: buildMigrationMd(report),
    },
  ];
}
