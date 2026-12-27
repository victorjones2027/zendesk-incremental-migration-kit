import fs from "node:fs";
import path from "node:path";
import { formatSnippet, isPlaceholderValue } from "./redactor.ts";
import type {
  Finding,
  IncrementalEndpointHit,
  IncrementalVariant,
  ScanResult,
} from "./types.ts";

const SUPPORTED_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".rb",
  ".go",
  ".php",
  ".java",
  ".cs",
  ".json",
  ".yml",
  ".yaml",
]);

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  "coverage",
  ".next",
  "target",
  "bin",
  "obj",
]);

const MAX_FILE_BYTES = 1_500_000;

const LANG_BY_EXT: Record<string, string> = {
  ".ts": "typescript",
  ".tsx": "typescript",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".py": "python",
  ".rb": "ruby",
  ".go": "go",
  ".php": "php",
  ".java": "java",
  ".cs": "csharp",
  ".json": "json",
  ".yml": "yaml",
  ".yaml": "yaml",
};

const INCREMENTAL_ENDPOINT_RE =
  /\/api\/v2\/incremental\/([a-z0-9_/-]+(?:\.json)?)/gi;

const ZENDESK_SUBDOMAIN_RE =
  /https?:\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.zendesk\.com\b/gi;

const API_TOKEN_ENV_RE =
  /\b(ZENDESK_API_TOKEN|ZENDESK_TOKEN|ZENDESK_AUTH_TOKEN|ZD_API_TOKEN|ZD_TOKEN|ZENDESK_BASIC_TOKEN)\b/g;

const EMAIL_TOKEN_PATTERNS: Array<{ re: RegExp; label: string }> = [
  {
    re: /\/token\s*:/i,
    label: "inline {email}/token:{token} basic auth",
  },
  {
    re: /["'`]\/token["'`]/i,
    label: "string concatenation with /token suffix",
  },
  {
    re: /auth\s*=\s*\([^)]*\/token[^)]*\)/i,
    label: "Python requests auth=(email/token, token)",
  },
  {
    re: /\$\{[^}]+\}\/token|\{\s*[^}]*email[^}]*\}\/token|#\{[^}]+\}\/token/i,
    label: "template-interpolated {email}/token credential",
  },
  {
    re: /["'`][^"'`\r\n]*email[^"'`\r\n]*\/token["'`]/i,
    label: "constructed email/token username",
  },
  {
    re: /base64.*\/token|Buffer\.from\([^)]*\/token|b64encode\([^)]*\/token|Base64\.strict_encode64\([^)]*\/token/i,
    label: "Base64-encoded Basic auth header using /token",
  },
];

const SDK_TOKEN_PATTERNS: Array<{ re: RegExp; langs?: Set<string>; label: string }> = [
  {
    re: /\b(?:config|client)\.token\s*=\s*(?!["']?$)/i,
    langs: new Set(["ruby", "python", "javascript", "typescript", "go", "php", "csharp", "java"]),
    label: "Zendesk SDK config.token / client.token option",
  },
  {
    re: /\btoken\s*:\s*(?:process\.env|os\.|ENV\[|\w*zendesk\w*|\w*zd_\w*|token\b|apiToken\b|api_token\b)/i,
    langs: new Set(["javascript", "typescript", "ruby", "yaml"]),
    label: "Zendesk JS/Ruby SDK token option",
  },
  {
    re: /\bapi_token\s*[:=]\s*(?!true\b|false\b|null\b|None\b)/i,
    label: "api_token credential option",
  },
  {
    re: /\bremoteUri\s*:/i,
    langs: new Set(["javascript", "typescript"]),
    label: "node-zendesk client initialization (check token vs oauth)",
  },
  {
    re: /\bUseAPIToken\b|\bWithAPIToken\b|\bSetAPIToken\b|\bapiToken\b/i,
    langs: new Set(["go", "java", "csharp", "php", "typescript", "javascript"]),
    label: "SDK API token builder/option",
  },
  {
    re: /->auth\s*\(\s*['"]basic['"]|Zenpy\s*\([^)]*token\s*=|ZendeskClient\s*\([^)]*token|zendesk\.NewClient/i,
    label: "Zendesk client library token authentication",
  },
];

const HARDCODED_ASSIGN_RE =
  /\b(zendesk[_-]?(?:api[_-]?)?(?:token|secret|key|password)|oauth[_-]?client[_-]?secret|zd[_-]?api[_-]?token|zd[_-]?token|client[_-]?secret|api[_-]?token)\b["']?\s*(?:[:=]|=>)\s*(["'`])([^"'`\r\n]{16,})\2/gi;

const HARDCODED_INLINE_EMAIL_TOKEN_RE =
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\/token:([^\s'"`\\),;]{12,})/i;

const HARDCODED_BASIC_HEADER_RE =
  /\bAuthorization["']?\s*[:=]\s*["'`]Basic\s+([A-Za-z0-9+/=]{16,})["'`]/i;

const HARDCODED_ZENDESK_ENV_VALUE_RE =
  /^\s*(?:export\s+)?(ZENDESK_API_TOKEN|ZENDESK_TOKEN|ZENDESK_OAUTH_CLIENT_SECRET|ZENDESK_CLIENT_SECRET|ZD_API_TOKEN|ZD_TOKEN)\s*[:=]\s*([^\s#'"`]{16,})/;

const LEGACY_OAUTH_TOKEN_RE = /\/api\/v2\/oauth\/tokens(?:\.json)?/i;
const OAUTH_AUTH_ENDPOINT_RE = /\/oauth\/authorizations(?:\/new)?\b/i;
const OAUTH_TOKEN_ENDPOINT_RE = /(?<!\/api\/v2)\/oauth\/tokens(?:\.json)?\b/i;
const OAUTH_GRANT_RE =
  /\bgrant_type\b.{0,40}\b(authorization_code|refresh_token|client_credentials)\b/i;
const BEARER_AUTH_RE = /Authorization["']?\s*[:=]\s*["'`]?Bearer\b/i;

function classifyIncremental(rawSubpath: string): {
  resource: string;
  variant: IncrementalVariant;
  severity: "BLOCKER" | "WARN";
  hint: string;
} {
  const clean = rawSubpath.replace(/\.json$/i, "").replace(/\/+$/, "").toLowerCase();
  if (clean.endsWith("/sample") || clean === "sample") {
    return {
      resource: clean.replace(/\/sample$/, "") || "sample",
      variant: "sample",
      severity: "WARN",
      hint: "Sample incremental endpoints are still blocked for third-party developers on 2027-01-19 (and cap output at 50 items). Move to customer-owned first-party OAuth or transactional List APIs.",
    };
  }
  if (clean.endsWith("/cursor")) {
    const resource = clean.replace(/\/cursor$/, "");
    return {
      resource,
      variant: "cursor",
      severity: "BLOCKER",
      hint: `Keep /api/v2/incremental/${resource}/cursor.json ONLY behind a customer-owned first-party OAuth 2.0 client (exempt from the 2027-01-19 third-party 403 block), or request a temporary 60-day admin extension while moving third-party apps to transactional endpoints.`,
    };
  }
  if (clean.startsWith("routing/") || clean === "routing") {
    return {
      resource: clean,
      variant: "routing",
      severity: "BLOCKER",
      hint: "Incremental routing endpoints hit HTTP 403 for third-party developers on 2027-01-19. Migrate authentication to customer-owned first-party OAuth 2.0 (exempt) or switch to standard routing list APIs.",
    };
  }
  if (
    clean === "tickets" ||
    clean === "users" ||
    clean === "organizations" ||
    clean === "ticket_events" ||
    clean === "ticket_metric_events" ||
    clean === "groups" ||
    clean === "items" ||
    clean === "attributes" ||
    clean === "attribute_values"
  ) {
    const cursorHint =
      clean === "tickets" || clean === "users"
        ? `Upgrade to /api/v2/incremental/${clean}/cursor.json (recommended over time-based start_time to avoid timestamp boundary duplicates/gaps) AND run under customer-owned first-party OAuth 2.0 (exempt).`
        : "Run under a customer-owned first-party OAuth 2.0 client (exempt from the 2027-01-19 third-party 403 block), or migrate to standard list/search/webhook APIs.";
    return {
      resource: clean,
      variant: "time-based",
      severity: "BLOCKER",
      hint: `Time-based incremental endpoint hits HTTP 403 for third-party developers on 2027-01-19. ${cursorHint}`,
    };
  }
  return {
    resource: clean,
    variant: "other",
    severity: "BLOCKER",
    hint: "All /api/v2/incremental/* endpoints return HTTP 403 for third-party developers starting 2027-01-19. Verify first-party OAuth exemption or migrate to transactional list/cursor endpoints.",
  };
}

function isCommentLine(line: string, ext: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (ext === ".py" || ext === ".rb" || ext === ".yml" || ext === ".yaml") {
    return trimmed.startsWith("#");
  }
  if (ext === ".php") {
    return trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*") || trimmed.startsWith("*");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function hasZendeskContext(fullText: string, filePath: string): boolean {
  return /zendesk|zd_api|zd_token|\/api\/v2\/incremental|\/oauth\/authorizations|\/oauth\/tokens|email\/token/i.test(
    `${filePath}\n${fullText}`
  );
}

function walkFiles(rootDir: string): { files: string[]; skippedFiles: number } {
  const files: string[] = [];
  let skippedFiles = 0;

  function visit(dir: string): void {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name.startsWith(".") && entry.name !== ".env.example") {
        // Still allow .github/workflows YAML if present
        if (entry.name !== ".github") {
          skippedFiles += 1;
          continue;
        }
      }
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          skippedFiles += 1;
          continue;
        }
        visit(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!SUPPORTED_EXTENSIONS.has(ext)) {
          skippedFiles += 1;
          continue;
        }
        const stat = fs.statSync(fullPath);
        if (stat.size > MAX_FILE_BYTES) {
          skippedFiles += 1;
          continue;
        }
        files.push(fullPath);
      }
    }
  }

  visit(rootDir);
  files.sort((a, b) => a.localeCompare(b));
  return { files, skippedFiles };
}

function extractProjectName(rootDir: string): string {
  const pkgPath = path.join(rootDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { name?: unknown };
      if (typeof parsed.name === "string" && parsed.name.trim()) {
        return parsed.name.trim();
      }
    } catch {
      // Fallback to directory name
    }
  }
  return path.basename(path.resolve(rootDir));
}

function isLikelyPlaceholderSubdomain(sub: string): boolean {
  const lower = sub.toLowerCase();
  return (
    lower === "yoursubdomain" ||
    lower === "subdomain" ||
    lower === "my-subdomain" ||
    lower === "mysubdomain" ||
    lower === "example" ||
    lower === "mycompany" ||
    lower === "company" ||
    lower === "acme" ||
    lower === "support" ||
    lower === "developer" ||
    lower === "docs" ||
    lower === "help"
  );
}

export function scanProject(inputDir: string): ScanResult {
  const rootDir = path.resolve(inputDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Input directory does not exist or is not a directory: ${rootDir}`);
  }

  const { files, skippedFiles } = walkFiles(rootDir);
  const findings: Finding[] = [];
  const incrementalHits: IncrementalEndpointHit[] = [];
  const envVarSet = new Set<string>();
  const subdomainSet = new Set<string>();
  const languageSet = new Set<string>();

  let cursorEndpointsCount = 0;
  let timeBasedEndpointsCount = 0;
  let sampleEndpointsCount = 0;
  let routingEndpointsCount = 0;
  let apiTokenAuthCount = 0;
  let hardcodedCredentialsCount = 0;
  let redactedSecretsCount = 0;
  let hasOAuthAuthEndpoint = false;
  let hasOAuthTokenEndpoint = false;
  let hasLegacyOAuthTokenEndpoint = false;
  let hasOAuthGrantFlow = false;
  let hasBearerAuth = false;

  let findingSeq = 0;
  const nextId = (): string => {
    findingSeq += 1;
    return `ZD-${String(findingSeq).padStart(4, "0")}`;
  };

  for (const absFile of files) {
    const relFile = path.relative(rootDir, absFile).replaceAll("\\", "/");
    const ext = path.extname(absFile).toLowerCase();
    const lang = LANG_BY_EXT[ext] ?? "unknown";
    const content = fs.readFileSync(absFile, "utf8");
    const zdContext = hasZendeskContext(content, relFile);
    const lines = content.split(/\r?\n/);

    let fileMatched = false;

    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineNum = idx + 1;
      const line = lines[idx];
      if (!line.trim()) continue;
      const comment = isCommentLine(line, ext);

      // Subdomains (ignore obvious doc placeholders)
      ZENDESK_SUBDOMAIN_RE.lastIndex = 0;
      let subMatch: RegExpExecArray | null;
      while ((subMatch = ZENDESK_SUBDOMAIN_RE.exec(line)) !== null) {
        const sub = subMatch[1];
        if (!isLikelyPlaceholderSubdomain(sub)) {
          subdomainSet.add(sub);
        }
      }

      // 1. Incremental API endpoints
      if (!comment) {
        INCREMENTAL_ENDPOINT_RE.lastIndex = 0;
        let incMatch: RegExpExecArray | null;
        while ((incMatch = INCREMENTAL_ENDPOINT_RE.exec(line)) !== null) {
          const fullEndpoint = `/api/v2/incremental/${incMatch[1]}`;
          const info = classifyIncremental(incMatch[1]);
          const { snippet, redactedCount } = formatSnippet(line);
          redactedSecretsCount += redactedCount;
          fileMatched = true;

          incrementalHits.push({
            endpoint: fullEndpoint,
            resource: info.resource,
            variant: info.variant,
            file: relFile,
            line: lineNum,
          });

          if (info.variant === "cursor") cursorEndpointsCount += 1;
          else if (info.variant === "time-based") timeBasedEndpointsCount += 1;
          else if (info.variant === "sample") sampleEndpointsCount += 1;
          else if (info.variant === "routing") routingEndpointsCount += 1;

          const category =
            info.variant === "cursor"
              ? "INCREMENTAL_CURSOR"
              : info.variant === "time-based"
                ? "INCREMENTAL_TIME_BASED"
                : info.variant === "sample"
                  ? "INCREMENTAL_SAMPLE"
                  : info.variant === "routing"
                    ? "INCREMENTAL_ROUTING"
                    : "INCREMENTAL_OTHER";

          findings.push({
            id: nextId(),
            severity: info.severity,
            category,
            deadline: "2027-01-19",
            file: relFile,
            line: lineNum,
            column: (incMatch.index ?? 0) + 1,
            snippet,
            message: `Zendesk Incremental API (${info.variant}): ${fullEndpoint} will return HTTP 403 for third-party developers starting 2027-01-19.`,
            migrationHint: info.hint,
            endpoint: fullEndpoint,
            variant: info.variant,
            language: lang,
          });
        }
      }

      // 2. Hardcoded credentials / API tokens / OAuth secrets (check all occurrences on a line, incl. minified JSON)
      if (zdContext && !comment) {
        const lineSecretCandidates: Array<{ index: number; value: string }> = [];
        HARDCODED_ASSIGN_RE.lastIndex = 0;
        let assignMatch: RegExpExecArray | null;
        while ((assignMatch = HARDCODED_ASSIGN_RE.exec(line)) !== null) {
          lineSecretCandidates.push({ index: assignMatch.index ?? 0, value: assignMatch[3] });
        }
        const inlineMatch = HARDCODED_INLINE_EMAIL_TOKEN_RE.exec(line);
        if (inlineMatch) {
          lineSecretCandidates.push({ index: inlineMatch.index ?? 0, value: inlineMatch[1] });
        }
        const basicMatch = HARDCODED_BASIC_HEADER_RE.exec(line);
        if (basicMatch) {
          lineSecretCandidates.push({ index: basicMatch.index ?? 0, value: basicMatch[1] });
        }
        const envMatchSecret = HARDCODED_ZENDESK_ENV_VALUE_RE.exec(line);
        if (envMatchSecret) {
          lineSecretCandidates.push({ index: envMatchSecret.index ?? 0, value: envMatchSecret[2] });
        }

        const { snippet, redactedCount } = formatSnippet(line);
        let addedForLine = false;
        for (const cand of lineSecretCandidates) {
          const isStaticEnvKeyName = /^(?:ZENDESK_[A-Z0-9_]+|ZD_[A-Z0-9_]+|YOUR_[A-Z0-9_]+)$/.test(
            cand.value
          );
          if (isPlaceholderValue(cand.value) || isStaticEnvKeyName) continue;
          hardcodedCredentialsCount += 1;
          addedForLine = true;
          fileMatched = true;
          findings.push({
            id: nextId(),
            severity: "BLOCKER",
            category: "HARDCODED_CREDENTIAL",
            deadline: "BOTH",
            file: relFile,
            line: lineNum,
            column: cand.index + 1,
            snippet,
            message: "Hardcoded Zendesk credential / token / OAuth secret detected (value redacted).",
            migrationHint:
              "Rotate/revoke this credential immediately, move secrets to a secret manager / .env (gitignored), and migrate API tokens to OAuth 2.0 before 2027-04-30.",
            language: lang,
          });
        }
        if (addedForLine) {
          redactedSecretsCount += Math.max(1, redactedCount);
        }
      }

      if (comment) continue;

      // 3. email/token Basic Auth patterns
      if (zdContext) {
        for (const pat of EMAIL_TOKEN_PATTERNS) {
          const m = pat.re.exec(line);
          if (m) {
            const { snippet, redactedCount } = formatSnippet(line);
            redactedSecretsCount += redactedCount;
            apiTokenAuthCount += 1;
            fileMatched = true;
            findings.push({
              id: nextId(),
              severity: "WARN",
              category: "EMAIL_TOKEN_BASIC_AUTH",
              deadline: "2027-04-30",
              file: relFile,
              line: lineNum,
              column: (m.index ?? 0) + 1,
              snippet,
              message: `Legacy email/token Basic Auth detected (${pat.label}). New API tokens were blocked on 2026-10-27; all remaining API tokens shut down on 2027-04-30.`,
              migrationHint:
                "Replace Basic {email}/token:{token} authentication with a first-party OAuth 2.0 Bearer access token (with refresh_token rotation before 2027-04-01).",
              language: lang,
              symbol: pat.label,
            });
            break;
          }
        }
      }

      // 4. API Token environment variables
      API_TOKEN_ENV_RE.lastIndex = 0;
      let envMatch: RegExpExecArray | null;
      while ((envMatch = API_TOKEN_ENV_RE.exec(line)) !== null) {
        const varName = envMatch[1];
        envVarSet.add(varName);
        const { snippet, redactedCount } = formatSnippet(line);
        redactedSecretsCount += redactedCount;
        apiTokenAuthCount += 1;
        fileMatched = true;
        findings.push({
          id: nextId(),
          severity: "WARN",
          category: "API_TOKEN_ENV_VAR",
          deadline: "2027-04-30",
          file: relFile,
          line: lineNum,
          column: (envMatch.index ?? 0) + 1,
          snippet,
          message: `Legacy API token env var "${varName}" referenced. Zendesk permanently disables API tokens on 2027-04-30.`,
          migrationHint:
            "Replace with ZENDESK_OAUTH_CLIENT_ID, ZENDESK_OAUTH_CLIENT_SECRET, ZENDESK_OAUTH_REDIRECT_URI, and encrypted token storage (see .env.example).",
          language: lang,
          symbol: varName,
        });
      }

      // 5. SDK token options (avoid duplicating lines already matched by API_TOKEN_ENV_RE or EMAIL_TOKEN_PATTERNS)
      if (zdContext) {
        const alreadyWarnedToken = findings.some(
          (f) =>
            f.file === relFile &&
            f.line === lineNum &&
            (f.category === "EMAIL_TOKEN_BASIC_AUTH" || f.category === "API_TOKEN_ENV_VAR")
        );
        if (!alreadyWarnedToken) {
          for (const pat of SDK_TOKEN_PATTERNS) {
            if (pat.langs && !pat.langs.has(lang)) continue;
            const m = pat.re.exec(line);
            if (m) {
              const { snippet, redactedCount } = formatSnippet(line);
              redactedSecretsCount += redactedCount;
              apiTokenAuthCount += 1;
              fileMatched = true;
              findings.push({
                id: nextId(),
                severity: "WARN",
                category: "SDK_TOKEN_AUTH",
                deadline: "2027-04-30",
                file: relFile,
                line: lineNum,
                column: (m.index ?? 0) + 1,
                snippet,
                message: `Zendesk SDK token-based auth detected (${pat.label}). API tokens stop working on 2027-04-30.`,
                migrationHint:
                  "Switch SDK authentication from `token` to `oauth: true` with a refreshed Bearer access token obtained from /oauth/tokens.",
                language: lang,
                symbol: pat.label,
              });
              break;
            }
          }
        }
      }

      // 6. OAuth migration status detection
      if (LEGACY_OAUTH_TOKEN_RE.test(line)) {
        hasLegacyOAuthTokenEndpoint = true;
        const { snippet, redactedCount } = formatSnippet(line);
        redactedSecretsCount += redactedCount;
        fileMatched = true;
        findings.push({
          id: nextId(),
          severity: "WARN",
          category: "OAUTH_LEGACY_TOKEN_API",
          deadline: "2027-04-01",
          file: relFile,
          line: lineNum,
          column: 1,
          snippet,
          message: "Deprecated direct OAuth token endpoint /api/v2/oauth/tokens detected.",
          migrationHint:
            "Migrate to POST https://{subdomain}.zendesk.com/oauth/tokens with grant_type=authorization_code, refresh_token, or client_credentials.",
          endpoint: "/api/v2/oauth/tokens",
          language: lang,
        });
      }

      if (zdContext && OAUTH_AUTH_ENDPOINT_RE.test(line)) {
        hasOAuthAuthEndpoint = true;
        const { snippet, redactedCount } = formatSnippet(line);
        redactedSecretsCount += redactedCount;
        fileMatched = true;
        findings.push({
          id: nextId(),
          severity: "INFO",
          category: "OAUTH_AUTH_ENDPOINT",
          deadline: "NONE",
          file: relFile,
          line: lineNum,
          column: 1,
          snippet,
          message: "Zendesk OAuth authorization endpoint (/oauth/authorizations) already referenced.",
          migrationHint:
            "Verify this uses a customer-owned first-party OAuth client with granular scopes (e.g. tickets:read users:read) and state/PKCE checks.",
          endpoint: "/oauth/authorizations/new",
          language: lang,
        });
      }

      if (zdContext && OAUTH_TOKEN_ENDPOINT_RE.test(line)) {
        hasOAuthTokenEndpoint = true;
        const { snippet, redactedCount } = formatSnippet(line);
        redactedSecretsCount += redactedCount;
        fileMatched = true;
        findings.push({
          id: nextId(),
          severity: "INFO",
          category: "OAUTH_TOKEN_ENDPOINT",
          deadline: "2027-04-01",
          file: relFile,
          line: lineNum,
          column: 1,
          snippet,
          message: "Zendesk OAuth token endpoint (/oauth/tokens) already referenced.",
          migrationHint:
            "Ensure single-use refresh_token rotation and token expiration handling are enforced before 2027-04-01.",
          endpoint: "/oauth/tokens",
          language: lang,
        });
      }

      if (zdContext) {
        const grantMatch = OAUTH_GRANT_RE.exec(line);
        if (grantMatch) {
          hasOAuthGrantFlow = true;
          const { snippet, redactedCount } = formatSnippet(line);
          redactedSecretsCount += redactedCount;
          fileMatched = true;
          findings.push({
            id: nextId(),
            severity: "INFO",
            category: "OAUTH_GRANT_FLOW",
            deadline: "2027-04-01",
            file: relFile,
            line: lineNum,
            column: (grantMatch.index ?? 0) + 1,
            snippet,
            message: `Zendesk OAuth grant_type="${grantMatch[1]}" detected.`,
            migrationHint:
              "Persist rotated refresh_token atomically on every refresh cycle to avoid invalid_grant errors under Zendesk's expiring OAuth token policy (2027-04-01).",
            symbol: grantMatch[1],
            language: lang,
          });
        }
      }

      if (zdContext && BEARER_AUTH_RE.test(line)) {
        hasBearerAuth = true;
        const { snippet, redactedCount } = formatSnippet(line);
        redactedSecretsCount += redactedCount;
        fileMatched = true;
        findings.push({
          id: nextId(),
          severity: "INFO",
          category: "BEARER_AUTH_DETECTED",
          deadline: "NONE",
          file: relFile,
          line: lineNum,
          column: 1,
          snippet,
          message: "Bearer Authorization header detected in Zendesk-related file.",
          migrationHint:
            "Confirm Bearer tokens come from a customer-owned OAuth client (not a shared third-party app or static token).",
          language: lang,
        });
      }
    }

    if (fileMatched && lang !== "unknown") {
      languageSet.add(lang);
    }
  }

  return {
    rootDir,
    projectName: extractProjectName(rootDir),
    scannedFiles: files.length,
    skippedFiles,
    findings,
    incrementalHits,
    cursorEndpointsCount,
    timeBasedEndpointsCount,
    sampleEndpointsCount,
    routingEndpointsCount,
    apiTokenAuthCount,
    hardcodedCredentialsCount,
    redactedSecretsCount,
    hasOAuthAuthEndpoint,
    hasOAuthTokenEndpoint,
    hasLegacyOAuthTokenEndpoint,
    hasOAuthGrantFlow,
    hasBearerAuth,
    detectedEnvVars: [...envVarSet].sort(),
    detectedSubdomains: [...subdomainSet].sort(),
    detectedLanguages: [...languageSet].sort(),
  };
}
