import type { AuditReport, AuditSummary, ScanResult } from "./types.ts";

export const TOOL_NAME = "zendesk-incremental-migration-kit";
export const TOOL_VERSION = "1.0.0";
export const INCREMENTAL_NOTICE_URL =
  "https://support.zendesk.com/hc/en-us/articles/11275429993498-Announcing-end-of-availability-of-Incremental-APIs-for-third-party-developers";
export const API_TOKEN_DEPRECATION_URL =
  "https://support.zendesk.com/hc/en-us/articles/4408889192858-Managing-API-token-access-to-the-Zendesk-API";
export const OAUTH_MIGRATION_URL =
  "https://developer.zendesk.com/documentation/authentication/oauth-migration/";
export const OAUTH_REFRESH_NOTICE_URL =
  "https://support.zendesk.com/hc/en-us/articles/9182123625370-Announcing-support-for-OAuth-refresh-token-grant-type-and-OAuth-access-and-refresh-token-expirations";

function computeRiskScore(scan: ScanResult): {
  score: number;
  level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
} {
  let score = 0;
  if (scan.incrementalHits.length > 0) {
    score += 40;
    if (scan.timeBasedEndpointsCount > 0) score += 15;
    if (scan.cursorEndpointsCount > 0) score += 10;
    if (scan.routingEndpointsCount > 0) score += 10;
  }
  if (scan.apiTokenAuthCount > 0) {
    score += 20;
    if (scan.apiTokenAuthCount >= 3) score += 5;
  }
  if (scan.hardcodedCredentialsCount > 0) {
    score += 25;
  }
  if (scan.hasLegacyOAuthTokenEndpoint) {
    score += 10;
  }
  const hasOAuthReady = scan.hasOAuthTokenEndpoint && scan.hasOAuthGrantFlow && scan.apiTokenAuthCount === 0;
  if (hasOAuthReady) {
    score = Math.max(0, score - 25);
  }
  const clamped = Math.min(100, score);
  const level =
    clamped >= 75 ? "CRITICAL" : clamped >= 50 ? "HIGH" : clamped >= 25 ? "MEDIUM" : "LOW";
  return { score: clamped, level };
}

function classifyOAuthStatus(
  scan: ScanResult
): "NOT_STARTED" | "PARTIAL" | "FIRST_PARTY_READY" {
  const anyOAuth =
    scan.hasOAuthAuthEndpoint ||
    scan.hasOAuthTokenEndpoint ||
    scan.hasOAuthGrantFlow ||
    scan.hasBearerAuth;
  if (!anyOAuth) return "NOT_STARTED";
  if (
    scan.hasOAuthTokenEndpoint &&
    scan.hasOAuthGrantFlow &&
    scan.apiTokenAuthCount === 0 &&
    !scan.hasLegacyOAuthTokenEndpoint
  ) {
    return "FIRST_PARTY_READY";
  }
  return "PARTIAL";
}

function chooseRecommendedPath(scan: ScanResult): {
  recommendedPath: string;
  estimatedPackageTier: string;
} {
  const hasInc = scan.incrementalHits.length > 0;
  const hasToken = scan.apiTokenAuthCount > 0;
  const hasTimeBased = scan.timeBasedEndpointsCount > 0;

  if (hasInc && hasToken && hasTimeBased) {
    return {
      recommendedPath:
        "Migrate time-based /api/v2/incremental/* calls to cursor-based pagination AND move authentication from email/token to a customer-owned first-party OAuth 2.0 client (single-use refresh_token rotation). Request the free 60-day admin extension only as a temporary bridge for third-party connections.",
      estimatedPackageTier:
        "$280–$350 (Full First-Party OAuth 2.0 + Cursor Pagination + API Token Removal PR)",
    };
  }
  if (hasInc && hasToken) {
    return {
      recommendedPath:
        "Keep cursor-based incremental syncs behind a customer-owned first-party OAuth 2.0 client (exempt from 2027-01-19 third-party 403 block) and remove legacy email/token auth before 2027-04-30.",
      estimatedPackageTier:
        "$250–$320 (First-Party OAuth 2.0 + Refresh Rotation + API Token Removal PR)",
    };
  }
  if (hasInc) {
    return {
      recommendedPath:
        "Confirm whether your integration runs via a customer-owned first-party OAuth client (exempt) or a third-party app (blocked with HTTP 403 on 2027-01-19; 60-day admin extension available). Upgrade any time-based incremental calls to cursor-based pagination.",
      estimatedPackageTier:
        "$200–$280 (Incremental Exemption / Cursor Pagination + OAuth Hardening PR)",
    };
  }
  if (hasToken) {
    return {
      recommendedPath:
        "Replace legacy email/token Basic Auth with a first-party OAuth 2.0 client and refresh_token rotation well ahead of the 2027-04-30 permanent API token shutdown.",
      estimatedPackageTier: "$200–$260 (API Token to First-Party OAuth 2.0 Migration PR)",
    };
  }
  return {
    recommendedPath:
      "No active Zendesk Incremental API or API token blockers detected. Double-check refresh_token rotation compliance ahead of 2027-04-01.",
    estimatedPackageTier: "Review only ($0 — no urgent migration required)",
  };
}

export function buildAuditReport(scan: ScanResult): AuditReport {
  let blockerCount = 0;
  let warnCount = 0;
  let infoCount = 0;
  for (const f of scan.findings) {
    if (f.severity === "BLOCKER") blockerCount += 1;
    else if (f.severity === "WARN") warnCount += 1;
    else infoCount += 1;
  }

  const { score, level } = computeRiskScore(scan);
  const { recommendedPath, estimatedPackageTier } = chooseRecommendedPath(scan);

  const summary: AuditSummary = {
    totalFindings: scan.findings.length,
    blockerCount,
    warnCount,
    infoCount,
    riskScore: score,
    riskLevel: level,
    incremental403Exposed: scan.incrementalHits.length > 0,
    apiTokenSunsetExposed: scan.apiTokenAuthCount > 0 || scan.hardcodedCredentialsCount > 0,
    oauthMigrationStatus: classifyOAuthStatus(scan),
    recommendedPath,
    estimatedPackageTier,
    keyDeadlines: {
      incrementalThirdPartyBlock: "2027-01-19",
      apiTokenNewCreationBlocked: "2026-10-27",
      oauthRefreshTokenMandatory: "2027-04-01",
      apiTokenHardShutdown: "2027-04-30",
    },
  };

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      generatedAt: new Date().toISOString(),
      references: {
        incrementalSunsetNotice: INCREMENTAL_NOTICE_URL,
        apiTokenDeprecation: API_TOKEN_DEPRECATION_URL,
      },
    },
    scan,
    summary,
  };
}
