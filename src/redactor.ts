export interface RedactionResult {
  text: string;
  redactedCount: number;
}

const PLACEHOLDER_RE =
  /^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|\{[^}]+\}|your[_-]|example|sample|dummy|placeholder|changeme|replace[_-]|test[_-]?token|fake[_-]?token|none|null|undefined|true|false|\.\.\.+|\*+)$/i;

const ENV_EXPR_RE =
  /(?:process\.env|os\.environ|os\.getenv|ENV\[|getenv\(|System\.getenv|Environment\.GetEnvironmentVariable)/i;

export function isPlaceholderValue(raw: string): boolean {
  const cleaned = raw.trim().replace(/^['"`]|['"`]$/g, "");
  if (cleaned.length === 0) return true;
  if (PLACEHOLDER_RE.test(cleaned)) return true;
  if (ENV_EXPR_RE.test(cleaned)) return true;
  if (/^x{6,}$/i.test(cleaned)) return true;
  return false;
}

function maskEmail(email: string): string {
  const at = email.indexOf("@");
  if (at <= 0) return "[REDACTED_EMAIL]";
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  return `${local[0]}***@${domain}`;
}

/**
 * Redacts credentials, Zendesk API tokens, OAuth client secrets, Bearer tokens,
 * Basic Auth blobs, email/token strings, and URL embedded passwords from a line.
 */
export function redactSecrets(input: string): RedactionResult {
  let text = input;
  let redactedCount = 0;

  // 1. URL embedded user:pass@host
  text = text.replace(
    /((?:https?|wss?):\/\/)([^:/\s@'"]+):([^@/\s'"]+)@/gi,
    (_m, proto: string, user: string, pass: string) => {
      if (isPlaceholderValue(pass)) return _m;
      redactedCount += 1;
      return `${proto}${user.includes("/token") ? "[REDACTED_EMAIL_TOKEN]" : user}:[REDACTED]@`;
    }
  );

  // 2. Inline email/token:secret (common in curl -u or config strings)
  text = text.replace(
    /([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\/token:([^\s'"`\\),;]+)/gi,
    (_m, email: string, token: string) => {
      if (isPlaceholderValue(token)) {
        return `${maskEmail(email)}/token:${token}`;
      }
      redactedCount += 1;
      return `${maskEmail(email)}/token:[REDACTED_TOKEN]`;
    }
  );

  // 3. Authorization: Basic <base64>
  text = text.replace(
    /\b(Basic\s+)([A-Za-z0-9+/=]{12,})/g,
    (_m, prefix: string, blob: string) => {
      if (isPlaceholderValue(blob)) return _m;
      redactedCount += 1;
      return `${prefix}[REDACTED_BASIC_AUTH]`;
    }
  );

  // 4. Authorization: Bearer <token>
  text = text.replace(
    /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi,
    (_m, prefix: string, tok: string) => {
      if (isPlaceholderValue(tok)) return _m;
      redactedCount += 1;
      return `${prefix}[REDACTED_BEARER_TOKEN]`;
    }
  );

  // 5. JWT tokens (eyJ...)
  text = text.replace(
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    () => {
      redactedCount += 1;
      return "[REDACTED_JWT]";
    }
  );

  // 6. Common provider/token prefixes (strictly redacted)
  text = text.replace(
    /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\b(?:sk_live|sk_test|pk_live|rk_live)_[A-Za-z0-9]{12,}\b|\bxox[baprs]-[A-Za-z0-9-]{12,}\b|\bzd(?:t|tok|api)?_[A-Za-z0-9_-]{12,}\b/gi,
    () => {
      redactedCount += 1;
      return "[REDACTED_SECRET]";
    }
  );

  // 7. Quoted secret/token/client_secret assignments (multi-language)
  text = text.replace(
    /((?:zendesk[_-]?(?:api[_-]?)?(?:token|secret|key|password)|api[_-]?token|oauth[_-]?client[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|zd[_-]?token|basic[_-]?auth|authorization_token|token)\s*["']?\s*(?:[:=]|=>)\s*)(["'`])([^"'`\r\n]{8,})\2/gi,
    (match, lhs: string, quote: string, val: string) => {
      if (isPlaceholderValue(val)) return match;
      redactedCount += 1;
      return `${lhs}${quote}[REDACTED]${quote}`;
    }
  );

  // 8. Unquoted .env / YAML style assignments: ZENDESK_API_TOKEN=abcdef123456...
  text = text.replace(
    /(\b(?:ZENDESK_API_TOKEN|ZENDESK_TOKEN|ZENDESK_OAUTH_CLIENT_SECRET|ZENDESK_CLIENT_SECRET|ZENDESK_ACCESS_TOKEN|ZENDESK_REFRESH_TOKEN|ZD_API_TOKEN|ZD_TOKEN)\s*[:=]\s*)([^\s#'"`]{8,})/gi,
    (match, lhs: string, val: string) => {
      if (isPlaceholderValue(val)) return match;
      redactedCount += 1;
      return `${lhs}[REDACTED]`;
    }
  );

  // 9. Python/curl tuple or flag literal token after /token", "secret..."
  text = text.replace(
    /(\/token["']?\s*,\s*)(["'])([^"'\r\n]{12,})\2/gi,
    (match, lhs: string, quote: string, val: string) => {
      if (isPlaceholderValue(val)) return match;
      redactedCount += 1;
      return `${lhs}${quote}[REDACTED_TOKEN]${quote}`;
    }
  );

  return { text, redactedCount };
}

/**
 * Truncates a redacted snippet safely for report rendering.
 */
export function formatSnippet(line: string, maxLen = 160): { snippet: string; redactedCount: number } {
  const { text, redactedCount } = redactSecrets(line.trim());
  const snippet = text.length > maxLen ? `${text.slice(0, maxLen - 3)}...` : text;
  return { snippet, redactedCount };
}
