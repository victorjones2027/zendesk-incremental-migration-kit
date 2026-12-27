import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { runCli } from "../src/cli.ts";
import { generateMigrationSkeleton } from "../src/generator.ts";
import { buildAuditReport } from "../src/mapper.ts";
import { redactSecrets } from "../src/redactor.ts";
import { formatReportJson, formatReportMarkdown, formatReportText } from "../src/reporter.ts";
import { scanProject } from "../src/scanner.ts";

function makeWorkspaceTempDir(prefix: string): string {
  const base = fs.existsSync("F:\\logs") ? "F:\\logs\\zendesk-kit-tests" : os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  return fs.mkdtempSync(path.join(base, prefix));
}

test("scanner detects all incremental endpoint variants (cursor vs time-based vs sample vs routing)", () => {
  const dir = makeWorkspaceTempDir("inc-variants-");
  try {
    fs.writeFileSync(
      path.join(dir, "sync.ts"),
      [
        'const a = "/api/v2/incremental/tickets/cursor.json";',
        'const b = "/api/v2/incremental/users/cursor";',
        'const c = "/api/v2/incremental/tickets.json?start_time=1";',
        'const d = "/api/v2/incremental/ticket_events.json";',
        'const e = "/api/v2/incremental/ticket_metric_events";',
        'const f = "/api/v2/incremental/users";',
        'const g = "/api/v2/incremental/organizations.json";',
        'const h = "/api/v2/incremental/users/sample.json";',
        'const i = "/api/v2/incremental/routing/attribute_values.json";',
      ].join("\n"),
      "utf8"
    );

    const scan = scanProject(dir);
    assert.equal(scan.incrementalHits.length, 9);
    assert.equal(scan.cursorEndpointsCount, 2);
    assert.equal(scan.timeBasedEndpointsCount, 5);
    assert.equal(scan.sampleEndpointsCount, 1);
    assert.equal(scan.routingEndpointsCount, 1);

    const sampleFinding = scan.findings.find((f) => f.category === "INCREMENTAL_SAMPLE");
    assert.ok(sampleFinding);
    assert.equal(sampleFinding.severity, "WARN");
    assert.equal(sampleFinding.deadline, "2027-01-19");

    const timeBasedFinding = scan.findings.find(
      (f) => f.category === "INCREMENTAL_TIME_BASED" && f.endpoint?.includes("/tickets.json")
    );
    assert.ok(timeBasedFinding);
    assert.equal(timeBasedFinding.severity, "BLOCKER");
    assert.match(timeBasedFinding.migrationHint, /cursor\.json/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scanner detects multi-language email/token auth patterns and API token env vars", () => {
  const dir = makeWorkspaceTempDir("auth-langs-");
  try {
    fs.writeFileSync(
      path.join(dir, "client.py"),
      [
        "import os, requests",
        'token = os.environ.get("ZENDESK_API_TOKEN")',
        'requests.get("https://myorg.zendesk.com/api/v2/users.json", auth=(f"{email}/token", token))',
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "client.rb"),
      [
        'require "zendesk_api"',
        "ZendeskAPI::Client.new do |config|",
        '  config.url = "https://myorg.zendesk.com/api/v2"',
        '  config.token = ENV["ZENDESK_TOKEN"]',
        "end",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "client.go"),
      [
        "package main",
        "// Zendesk client",
        'req.SetBasicAuth(email+"/token", apiToken)',
        'client.UseAPIToken(zdToken)',
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "client.js"),
      [
        'const zd = require("node-zendesk");',
        "const client = zd.createClient({",
        '  remoteUri: "https://myorg.zendesk.com/api/v2",',
        '  token: process.env.ZD_API_TOKEN,',
        "});",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "client.php"),
      [
        "<?php",
        "// zendesk integration",
        "$client->auth('basic', ['username' => $email, 'token' => $api_token]);",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "Client.java"),
      [
        "// zendesk java client",
        "String header = email + \"/token:\" + apiToken;",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "Client.cs"),
      [
        "// zendesk csharp client",
        'var auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{email}/token:{token}"));',
      ].join("\n"),
      "utf8"
    );

    const scan = scanProject(dir);
    assert.ok(scan.apiTokenAuthCount >= 7, `expected >=7 token auth hits, got ${scan.apiTokenAuthCount}`);
    assert.ok(scan.detectedEnvVars.includes("ZENDESK_API_TOKEN"));
    assert.ok(scan.detectedEnvVars.includes("ZENDESK_TOKEN"));
    assert.ok(scan.detectedEnvVars.includes("ZD_API_TOKEN"));
    assert.ok(scan.detectedSubdomains.includes("myorg"));
    assert.ok(scan.detectedLanguages.includes("python"));
    assert.ok(scan.detectedLanguages.includes("ruby"));
    assert.ok(scan.detectedLanguages.includes("go"));
    assert.ok(scan.detectedLanguages.includes("javascript"));
    assert.ok(scan.detectedLanguages.includes("php"));
    assert.ok(scan.detectedLanguages.includes("java"));
    assert.ok(scan.detectedLanguages.includes("csharp"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("redactor strips hardcoded tokens, inline email/token, Basic, Bearer, and OAuth secrets", () => {
  const synthToken = ["FAKE", "ZD", "99a8b7c6d5e4f3a2b1c0d9e8f7"].join("");
  const synthSecret = ["FAKE", "OAUTH", "SECRET", "112233445566778899"].join("");
  const synthBasic = Buffer.from(`alice@company.test/token:${synthToken}`).toString("base64");
  const synthBearer = ["fake", "bearer", "token", "abcdefghijklmnop123456"].join("_");

  const r1 = redactSecrets(`curl -u alice@company.test/token:${synthToken} https://x.zendesk.com`);
  assert.equal(r1.text.includes(synthToken), false);
  assert.match(r1.text, /\[REDACTED_TOKEN\]/);
  assert.match(r1.text, /a\*\*\*@company\.test/);

  const r2 = redactSecrets(`Authorization: Basic ${synthBasic}`);
  assert.equal(r2.text.includes(synthBasic), false);
  assert.match(r2.text, /\[REDACTED_BASIC_AUTH\]/);

  const r3 = redactSecrets(`Authorization: Bearer ${synthBearer}`);
  assert.equal(r3.text.includes(synthBearer), false);
  assert.match(r3.text, /\[REDACTED_BEARER_TOKEN\]/);

  const dir = makeWorkspaceTempDir("redaction-scan-");
  try {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({
        zendesk_subdomain: "acme-support",
        zendesk_api_token: synthToken,
        oauth_client_secret: synthSecret,
        endpoint: "/api/v2/incremental/tickets/cursor.json",
      }),
      "utf8"
    );

    const scan = scanProject(dir);
    assert.ok(scan.hardcodedCredentialsCount >= 2);
    const report = buildAuditReport(scan);
    const outputs = [
      formatReportJson(report),
      formatReportMarkdown(report),
      formatReportText(report),
    ];
    for (const out of outputs) {
      assert.equal(out.includes(synthToken), false, "Plaintext API token leaked into report");
      assert.equal(out.includes(synthSecret), false, "Plaintext OAuth secret leaked into report");
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scanner distinguishes existing first-party OAuth readiness vs legacy /api/v2/oauth/tokens", () => {
  const dirReady = makeWorkspaceTempDir("oauth-ready-");
  const dirLegacy = makeWorkspaceTempDir("oauth-legacy-");
  try {
    fs.writeFileSync(
      path.join(dirReady, "oauth.ts"),
      [
        'const authUrl = "https://tenant.zendesk.com/oauth/authorizations/new";',
        'const tokenUrl = "https://tenant.zendesk.com/oauth/tokens";',
        'const body = { grant_type: "refresh_token" };',
        'const headers = { Authorization: `Bearer ${accessToken}` };',
      ].join("\n"),
      "utf8"
    );
    const readyReport = buildAuditReport(scanProject(dirReady));
    assert.equal(readyReport.summary.oauthMigrationStatus, "FIRST_PARTY_READY");
    assert.equal(readyReport.summary.blockerCount, 0);

    fs.writeFileSync(
      path.join(dirLegacy, "legacy_oauth.ts"),
      'const legacy = "https://tenant.zendesk.com/api/v2/oauth/tokens.json";\n',
      "utf8"
    );
    const legacyReport = buildAuditReport(scanProject(dirLegacy));
    assert.equal(legacyReport.summary.oauthMigrationStatus, "NOT_STARTED");
    assert.equal(legacyReport.scan.hasLegacyOAuthTokenEndpoint, true);
    assert.ok(
      legacyReport.scan.findings.some((f) => f.category === "OAUTH_LEGACY_TOKEN_API")
    );
  } finally {
    fs.rmSync(dirReady, { recursive: true, force: true });
    fs.rmSync(dirLegacy, { recursive: true, force: true });
  }
});

test("CLI audit --fail-on-blocker exits 2 on blockers and 0 on clean repo, generate writes zero secrets", async () => {
  const exampleDir = path.resolve("examples/sample-zendesk-app");
  const outDir = makeWorkspaceTempDir("cli-out-");
  const cleanDir = makeWorkspaceTempDir("cli-clean-");
  try {
    fs.writeFileSync(path.join(cleanDir, "index.ts"), "export const ok = true;\n", "utf8");

    const jsonReportPath = path.join(outDir, "report.json");
    const codeBlocker = await runCli([
      "audit",
      "--input",
      exampleDir,
      "--format",
      "json",
      "--fail-on-blocker",
      "--out",
      jsonReportPath,
    ]);
    assert.equal(codeBlocker, 2);
    const parsed = JSON.parse(fs.readFileSync(jsonReportPath, "utf8"));
    assert.ok(parsed.summary.blockerCount > 0);
    assert.equal(parsed.summary.keyDeadlines.incrementalThirdPartyBlock, "2027-01-19");
    assert.equal(parsed.summary.keyDeadlines.apiTokenHardShutdown, "2027-04-30");

    const codeClean = await runCli([
      "audit",
      "--input",
      cleanDir,
      "--format",
      "text",
      "--fail-on-blocker",
    ]);
    assert.equal(codeClean, 0);

    const migDir = path.join(outDir, "skeleton");
    const codeMig = await runCli(["migrate", "--input", exampleDir, "--out", migDir]);
    assert.equal(codeMig, 0);
    assert.ok(fs.existsSync(path.join(migDir, "src/zendesk-oauth-client.ts")));
    assert.ok(fs.existsSync(path.join(migDir, ".env.example")));
    assert.ok(fs.existsSync(path.join(migDir, "MIGRATION.md")));
    assert.ok(fs.existsSync(path.join(migDir, "audit-report.json")));
    assert.ok(fs.existsSync(path.join(migDir, "audit-report.md")));

    const envExample = fs.readFileSync(path.join(migDir, ".env.example"), "utf8");
    assert.match(envExample, /ZENDESK_SUBDOMAIN=samplehelp/);
    assert.match(envExample, /ZENDESK_OAUTH_CLIENT_ID=<SET_ME_CLIENT_ID>/);
    assert.match(envExample, /ZENDESK_OAUTH_CLIENT_SECRET=<SET_ME_CLIENT_SECRET>/);
    assert.match(envExample, /ZENDESK_OAUTH_REDIRECT_URI=/);

    const migrationMd = fs.readFileSync(path.join(migDir, "MIGRATION.md"), "utf8");
    assert.match(migrationMd, /60-day/);
    assert.match(migrationMd, /2027-01-19/);
    assert.match(migrationMd, /2027-04-30/);
    assert.match(migrationMd, /2027-04-01/);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(cleanDir, { recursive: true, force: true });
  }
});

test("generated zendesk-oauth-client.ts runs under Node 22 strip-types with mock fetch (auth, exchange, refresh rotation, 429 Retry-After, 403 hint, cursor pagination)", async () => {
  const dir = makeWorkspaceTempDir("gen-client-");
  try {
    const report = buildAuditReport(scanProject(path.resolve("examples/sample-zendesk-app")));
    const files = generateMigrationSkeleton(report);
    for (const file of files) {
      const dest = path.join(dir, file.relativePath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, file.content, "utf8");
    }

    const modUrl = pathToFileURL(path.join(dir, "src/zendesk-oauth-client.ts")).href;
    const mod = await import(modUrl);
    const { ZendeskOAuthClient, InMemoryTokenStore, ZendeskApiError, parseRetryAfterMs } = mod;

    assert.equal(parseRetryAfterMs("3"), 3000);
    assert.equal(parseRetryAfterMs(null), null);

    let fakeNow = 1_700_000_000_000;
    const sleeps: number[] = [];
    const calls: Array<{ url: string; method: string; auth: string | null; body: string }> = [];
    let refreshCount = 0;
    let cursorCallCount = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const auth = headers.get("Authorization");
      const body = typeof init?.body === "string" ? init.body : "";
      calls.push({ url, method, auth, body });

      if (url.endsWith("/oauth/tokens") && body.includes("grant_type=authorization_code")) {
        return new Response(
          JSON.stringify({
            access_token: "acc-initial",
            refresh_token: "ref-1",
            expires_in: 1800,
            token_type: "bearer",
            scope: "tickets:read users:read",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url.endsWith("/oauth/tokens") && body.includes("grant_type=refresh_token")) {
        refreshCount += 1;
        assert.match(body, /refresh_token=ref-1/);
        return new Response(
          JSON.stringify({
            access_token: "acc-rotated-2",
            refresh_token: "ref-2",
            expires_in: 1800,
            token_type: "bearer",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url.includes("/api/v2/incremental/tickets/cursor.json")) {
        cursorCallCount += 1;
        if (cursorCallCount === 1) {
          return new Response("Too Many Requests", {
            status: 429,
            headers: { "Retry-After": "2" },
          });
        }
        if (cursorCallCount === 2) {
          return new Response(
            JSON.stringify({
              tickets: [{ id: 101 }, { id: 102 }],
              end_of_stream: false,
              meta: { has_more: true, after_cursor: "CUR_PAGE_2" },
              links: {
                next: "https://acme.zendesk.com/api/v2/incremental/tickets/cursor.json?cursor=CUR_PAGE_2",
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            tickets: [{ id: 103 }],
            end_of_stream: true,
            meta: { has_more: false, after_cursor: "CUR_FINAL" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url.includes("/api/v2/incremental/forbidden-test")) {
        return new Response('{"error":"Forbidden"}', { status: 403 });
      }

      return new Response("Not Found", { status: 404 });
    };

    const store = new InMemoryTokenStore();
    const client = new ZendeskOAuthClient({
      subdomain: "acme",
      clientId: "cid-1",
      clientSecret: "csec-1",
      redirectUri: "https://app.example.com/cb",
      fetchImpl: mockFetch,
      sleepImpl: async (ms: number) => {
        sleeps.push(ms);
      },
      nowImpl: () => fakeNow,
      tokenStore: store,
      baseBackoffMs: 100,
    });

    // 1. Build authorization URL with PKCE
    const authUrl = client.getAuthorizationUrl({
      state: "xyz123",
      codeChallenge: "chal",
    });
    const parsedUrl = new URL(authUrl);
    assert.equal(parsedUrl.origin, "https://acme.zendesk.com");
    assert.equal(parsedUrl.pathname, "/oauth/authorizations/new");
    assert.equal(parsedUrl.searchParams.get("response_type"), "code");
    assert.equal(parsedUrl.searchParams.get("client_id"), "cid-1");
    assert.equal(parsedUrl.searchParams.get("scope"), "tickets:read users:read");
    assert.equal(parsedUrl.searchParams.get("state"), "xyz123");
    assert.equal(parsedUrl.searchParams.get("code_challenge_method"), "S256");

    // 2. Exchange authorization code
    const tokens = await client.exchangeAuthorizationCode({ code: "code-abc" });
    assert.equal(tokens.accessToken, "acc-initial");
    assert.equal(tokens.refreshToken, "ref-1");

    // 3. Advance clock past expiry minus skew -> concurrent calls coalesce into 1 refresh
    fakeNow += 1790 * 1000;
    const [t1, t2] = await Promise.all([
      client.getValidAccessToken(),
      client.getValidAccessToken(),
    ]);
    assert.equal(t1, "acc-rotated-2");
    assert.equal(t2, "acc-rotated-2");
    assert.equal(refreshCount, 1);
    const saved = await store.get();
    assert.equal(saved.refreshToken, "ref-2", "Rotated single-use refresh_token must be persisted");

    // 4. Cursor pagination handles 429 Retry-After + follows meta.after_cursor
    const seenCursors: Array<string | null> = [];
    const result = await client.fetchIncrementalTicketsCursor({
      startTime: 1_700_000_000,
      onPage: (p: { afterCursor: string | null }) => {
        seenCursors.push(p.afterCursor);
      },
    });
    assert.deepEqual(sleeps, [2000]);
    assert.equal(result.pagesFetched, 2);
    assert.equal(result.items.length, 3);
    assert.equal(result.lastCursor, "CUR_FINAL");
    assert.deepEqual(seenCursors, ["CUR_PAGE_2", "CUR_FINAL"]);
    assert.equal(
      calls.find((c) => c.url.includes("cursor.json"))?.auth,
      "Bearer acc-rotated-2"
    );

    // 5. Hard 403 throws ZendeskApiError with 2027-01-19 first-party OAuth guidance
    await assert.rejects(
      () => client.requestJson("/api/v2/incremental/forbidden-test"),
      (err: unknown) => {
        assert.ok(err instanceof ZendeskApiError);
        assert.equal(err.status, 403);
        assert.match(err.message, /2027-01-19/);
        assert.match(err.message, /first-party OAuth/i);
        return true;
      }
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

