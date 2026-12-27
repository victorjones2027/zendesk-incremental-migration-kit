import type { AuditReport } from "./types.ts";

export function formatReportJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatReportText(report: AuditReport): string {
  const { scan, summary, tool } = report;
  const lines: string[] = [
    `${tool.name} v${tool.version}`,
    `Deadlines: Incremental 3rd-party HTTP 403 = ${summary.keyDeadlines.incrementalThirdPartyBlock} | API Tokens new creation blocked = ${summary.keyDeadlines.apiTokenNewCreationBlocked} | OAuth refresh mandatory = ${summary.keyDeadlines.oauthRefreshTokenMandatory} | API Tokens hard shutdown = ${summary.keyDeadlines.apiTokenHardShutdown}`,
    `Project: ${scan.projectName} | Files scanned: ${scan.scannedFiles} (skipped: ${scan.skippedFiles})`,
    `Risk: ${summary.riskLevel} (${summary.riskScore}/100) | Findings: ${summary.totalFindings} (BLOCKER: ${summary.blockerCount}, WARN: ${summary.warnCount}, INFO: ${summary.infoCount})`,
    `Incremental hits: ${scan.incrementalHits.length} (cursor: ${scan.cursorEndpointsCount}, time-based: ${scan.timeBasedEndpointsCount}, sample: ${scan.sampleEndpointsCount}, routing: ${scan.routingEndpointsCount})`,
    `API Token / Basic Auth hits: ${scan.apiTokenAuthCount} | Hardcoded secrets redacted: ${scan.hardcodedCredentialsCount} (total redactions: ${scan.redactedSecretsCount})`,
    `OAuth migration status: ${summary.oauthMigrationStatus}`,
    `Recommended path: ${summary.recommendedPath}`,
    `Estimated Fixed-Price PR Tier: ${summary.estimatedPackageTier}`,
  ];

  if (scan.findings.length > 0) {
    lines.push("", "Findings:");
    for (const f of scan.findings) {
      lines.push(
        `  [${f.severity}] [${f.deadline}] ${f.file}:${f.line} (${f.category}) - ${f.message}`,
        `    > ${f.snippet}`,
        `    Fix: ${f.migrationHint}`
      );
    }
  }

  return lines.join("\n");
}

function escapeMdCell(value: string): string {
  return value.replaceAll("|", "\\|").replaceAll("\n", " ");
}

export function formatReportMarkdown(report: AuditReport): string {
  const { scan, summary, tool } = report;
  const lines: string[] = [
    `# Zendesk Incremental API & API Token Migration Audit`,
    ``,
    `- **Project:** \`${scan.projectName}\``,
    `- **Generated:** ${tool.generatedAt} by \`${tool.name} v${tool.version}\``,
    `- **Files scanned:** ${scan.scannedFiles} (skipped: ${scan.skippedFiles})`,
    `- **Risk:** **${summary.riskLevel}** (${summary.riskScore}/100)`,
    `- **Findings:** ${summary.totalFindings} (BLOCKER: **${summary.blockerCount}**, WARN: **${summary.warnCount}**, INFO: **${summary.infoCount}**)`,
    `- **OAuth Migration Status:** \`${summary.oauthMigrationStatus}\``,
    `- **Secrets Redacted:** ${scan.redactedSecretsCount} (hardcoded credential findings: ${scan.hardcodedCredentialsCount})`,
    ``,
    `## Key Zendesk Deadlines`,
    ``,
    `| Milestone | Date | Impact on This Repo |`,
    `| --- | --- | --- |`,
    `| API Token new creation blocked | \`${summary.keyDeadlines.apiTokenNewCreationBlocked}\` | Existing active tokens keep working until 2027-04-30; no replacements can be generated |`,
    `| Incremental APIs 3rd-party HTTP 403 | \`${summary.keyDeadlines.incrementalThirdPartyBlock}\` | ${summary.incremental403Exposed ? `**EXPOSED** (${scan.incrementalHits.length} endpoint hit(s))` : "Not detected"} |`,
    `| OAuth refresh_token rotation mandatory | \`${summary.keyDeadlines.oauthRefreshTokenMandatory}\` | Required for all local/customer OAuth clients |`,
    `| API Tokens permanent shutdown | \`${summary.keyDeadlines.apiTokenHardShutdown}\` | ${summary.apiTokenSunsetExposed ? `**EXPOSED** (${scan.apiTokenAuthCount} token auth hit(s))` : "Not detected"} |`,
    ``,
    `## Recommended Path`,
    ``,
    `${summary.recommendedPath}`,
    ``,
    `- **Estimated Fixed-Price Async PR Tier:** ${summary.estimatedPackageTier}`,
    `- **Breakdown:** cursor=${scan.cursorEndpointsCount}, time-based=${scan.timeBasedEndpointsCount}, sample=${scan.sampleEndpointsCount}, routing=${scan.routingEndpointsCount}, apiTokenAuth=${scan.apiTokenAuthCount}`,
  ];

  if (scan.detectedEnvVars.length > 0) {
    lines.push(`- **Legacy Env Vars Detected:** ${scan.detectedEnvVars.map((v) => `\`${v}\``).join(", ")}`);
  }
  if (scan.detectedSubdomains.length > 0) {
    lines.push(`- **Subdomains Detected:** ${scan.detectedSubdomains.map((s) => `\`${s}\``).join(", ")}`);
  }

  lines.push(``, `## Detailed Findings`, ``);

  if (scan.findings.length === 0) {
    lines.push(`No Zendesk Incremental API or API Token findings detected.`);
  } else {
    lines.push(`| Severity | Deadline | Location | Category | Summary | Redacted Snippet |`);
    lines.push(`| --- | --- | --- | --- | --- | --- |`);
    for (const f of scan.findings) {
      lines.push(
        `| **${f.severity}** | \`${f.deadline}\` | \`${f.file}:${f.line}\` | \`${f.category}\` | ${escapeMdCell(f.message)} | \`${escapeMdCell(f.snippet)}\` |`
      );
    }

    lines.push(``, `## Migration Hints`, ``);
    for (const f of scan.findings) {
      lines.push(`- **\`${f.file}:${f.line}\` (\`${f.category}\`):** ${f.migrationHint}`);
    }
  }

  lines.push(
    ``,
    `## Official References`,
    ``,
    `- [End of availability of Incremental APIs for third-party developers](${tool.references.incrementalSunsetNotice})`,
    `- [Zendesk API token deprecation timeline](${tool.references.apiTokenDeprecation})`
  );

  return lines.join("\n");
}
