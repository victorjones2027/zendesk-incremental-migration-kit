import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { generateMigrationSkeleton } from "./generator.ts";
import { buildAuditReport, TOOL_NAME, TOOL_VERSION } from "./mapper.ts";
import { formatReportJson, formatReportMarkdown, formatReportText } from "./reporter.ts";
import { scanProject } from "./scanner.ts";

interface CliArgs {
  command: string;
  input?: string;
  out?: string;
  format: "text" | "json" | "markdown";
  subdomain?: string;
  redirectUri?: string;
  failOnBlocker: boolean;
  help: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    command: argv[0] ?? "help",
    format: "text",
    failOnBlocker: false,
    help: false,
  };

  for (let i = 1; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      args.help = true;
    } else if (token === "--input" || token === "-i") {
      args.input = argv[++i];
    } else if (token === "--out" || token === "-o") {
      args.out = argv[++i];
    } else if (token === "--format" || token === "-f") {
      const val = argv[++i];
      if (val !== "text" && val !== "json" && val !== "markdown") {
        throw new Error(`Invalid --format "${val}". Use text, json, or markdown.`);
      }
      args.format = val;
    } else if (token === "--subdomain") {
      args.subdomain = argv[++i];
    } else if (token === "--redirect-uri") {
      args.redirectUri = argv[++i];
    } else if (token === "--fail-on-blocker") {
      args.failOnBlocker = true;
    } else {
      throw new Error(`Unknown option: ${token}`);
    }
  }

  return args;
}

function printHelp(): void {
  console.log(`${TOOL_NAME} (v${TOOL_VERSION})
Offline Zendesk Incremental API (2027-01-19 HTTP 403) & API Token (2027-04-30) auditor + first-party OAuth 2.0 skeleton generator

Usage:
  node --experimental-strip-types bin/zendesk-migrate.ts <command> [options]

Commands:
  audit      Scan a local repo for /api/v2/incremental/*, email/token auth, secrets, and OAuth status
  generate   Generate a zero-secret first-party OAuth 2.0 starter skeleton (client, .env.example, MIGRATION.md)
  migrate    Run both audit (writes audit-report.json + audit-report.md) and generate

Options:
  --input, -i <dir>          Path to local repository directory (required)
  --out, -o <dir|file>       Output directory for generate/migrate (or report file for audit)
  --format, -f <fmt>         Report format for audit: text | json | markdown (default: text)
  --subdomain <name>         Override detected Zendesk subdomain in .env.example
  --redirect-uri <url>       Override OAuth redirect URI in .env.example
  --fail-on-blocker          Exit with code 2 when any BLOCKER finding is detected
  --help, -h                 Show this help text`);
}

function writeGeneratedFiles(outDir: string, files: Array<{ relativePath: string; content: string }>): void {
  const absOut = path.resolve(outDir);
  fs.mkdirSync(absOut, { recursive: true });
  for (const file of files) {
    const dest = path.join(absOut, file.relativePath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, file.content, "utf8");
  }
}

export async function runCli(argv: string[]): Promise<number> {
  try {
    const args = parseArgs(argv);
    if (args.help || args.command === "help" || args.command === "--help" || args.command === "-h") {
      printHelp();
      return 0;
    }

    if (!["audit", "generate", "migrate"].includes(args.command)) {
      console.error(`Unknown command: ${args.command}`);
      printHelp();
      return 1;
    }

    if (!args.input) {
      console.error("Missing required --input <dir> option.");
      return 1;
    }

    const scan = scanProject(args.input);
    const report = buildAuditReport(scan);

    if (args.command === "audit") {
      const rendered =
        args.format === "json"
          ? formatReportJson(report)
          : args.format === "markdown"
            ? formatReportMarkdown(report)
            : formatReportText(report);

      if (args.out) {
        const dest = path.resolve(args.out);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, rendered + "\n", "utf8");
        console.log(`Audit report written to ${dest}`);
      } else {
        console.log(rendered);
      }

      return args.failOnBlocker && report.summary.blockerCount > 0 ? 2 : 0;
    }

    if (!args.out) {
      console.error(`Command "${args.command}" requires --out <dir>.`);
      return 1;
    }

    const generated = generateMigrationSkeleton(report, {
      subdomain: args.subdomain,
      redirectUri: args.redirectUri,
    });
    writeGeneratedFiles(args.out, generated);

    if (args.command === "migrate") {
      writeGeneratedFiles(args.out, [
        { relativePath: "audit-report.json", content: formatReportJson(report) + "\n" },
        { relativePath: "audit-report.md", content: formatReportMarkdown(report) + "\n" },
      ]);
    }

    console.log(
      `Generated ${generated.length} file(s) in ${path.resolve(args.out)} (risk: ${report.summary.riskLevel} ${report.summary.riskScore}/100, blockers: ${report.summary.blockerCount}, warns: ${report.summary.warnCount}).`
    );
    return args.failOnBlocker && report.summary.blockerCount > 0 ? 2 : 0;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const code = await runCli(process.argv.slice(2));
  if (code !== 0) process.exitCode = code;
}
