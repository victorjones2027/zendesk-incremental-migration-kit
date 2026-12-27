export type Severity = "BLOCKER" | "WARN" | "INFO";

export type DeadlineImpact =
  | "2027-01-19"
  | "2027-04-30"
  | "2027-04-01"
  | "BOTH"
  | "NONE";

export type IncrementalVariant =
  | "cursor"
  | "time-based"
  | "sample"
  | "routing"
  | "other";

export type FindingCategory =
  | "INCREMENTAL_CURSOR"
  | "INCREMENTAL_TIME_BASED"
  | "INCREMENTAL_SAMPLE"
  | "INCREMENTAL_ROUTING"
  | "INCREMENTAL_OTHER"
  | "EMAIL_TOKEN_BASIC_AUTH"
  | "API_TOKEN_ENV_VAR"
  | "SDK_TOKEN_AUTH"
  | "HARDCODED_CREDENTIAL"
  | "OAUTH_LEGACY_TOKEN_API"
  | "OAUTH_AUTH_ENDPOINT"
  | "OAUTH_TOKEN_ENDPOINT"
  | "OAUTH_GRANT_FLOW"
  | "BEARER_AUTH_DETECTED";

export interface Finding {
  id: string;
  severity: Severity;
  category: FindingCategory;
  deadline: DeadlineImpact;
  file: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  migrationHint: string;
  endpoint?: string;
  variant?: IncrementalVariant;
  language?: string;
  symbol?: string;
}

export interface IncrementalEndpointHit {
  endpoint: string;
  resource: string;
  variant: IncrementalVariant;
  file: string;
  line: number;
}

export interface ScanResult {
  rootDir: string;
  projectName: string;
  scannedFiles: number;
  skippedFiles: number;
  findings: Finding[];
  incrementalHits: IncrementalEndpointHit[];
  cursorEndpointsCount: number;
  timeBasedEndpointsCount: number;
  sampleEndpointsCount: number;
  routingEndpointsCount: number;
  apiTokenAuthCount: number;
  hardcodedCredentialsCount: number;
  redactedSecretsCount: number;
  hasOAuthAuthEndpoint: boolean;
  hasOAuthTokenEndpoint: boolean;
  hasLegacyOAuthTokenEndpoint: boolean;
  hasOAuthGrantFlow: boolean;
  hasBearerAuth: boolean;
  detectedEnvVars: string[];
  detectedSubdomains: string[];
  detectedLanguages: string[];
}

export interface AuditSummary {
  totalFindings: number;
  blockerCount: number;
  warnCount: number;
  infoCount: number;
  riskScore: number;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  incremental403Exposed: boolean;
  apiTokenSunsetExposed: boolean;
  oauthMigrationStatus: "NOT_STARTED" | "PARTIAL" | "FIRST_PARTY_READY";
  recommendedPath: string;
  estimatedPackageTier: string;
  keyDeadlines: {
    incrementalThirdPartyBlock: string;
    apiTokenNewCreationBlocked: string;
    oauthRefreshTokenMandatory: string;
    apiTokenHardShutdown: string;
  };
}

export interface AuditReport {
  tool: {
    name: string;
    version: string;
    generatedAt: string;
    references: {
      incrementalSunsetNotice: string;
      apiTokenDeprecation: string;
    };
  };
  scan: ScanResult;
  summary: AuditSummary;
}

export interface GeneratedFile {
  relativePath: string;
  content: string;
}

export interface GenerateOptions {
  subdomain?: string;
  redirectUri?: string;
  scopes?: string[];
}
