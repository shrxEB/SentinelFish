export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type InvestigationMode = "workspace" | "cve" | "domain" | "threat";

export type EvidenceLane =
  | "official-advisory"
  | "vendor-patch"
  | "exploit-intel"
  | "domain-intel"
  | "code-analysis";

export type VerificationBadge =
  | "Official Advisory"
  | "Active Exploitation"
  | "PoC Observed"
  | "Domain Intel"
  | "Verified in Code";

export interface DependencyInfo {
  name: string;
  version: string;
  ecosystem: "npm" | "pypi" | "go" | "other";
  sourceFile: string;
  isDev?: boolean;
}

export interface DiscoveredDomain {
  domain: string;
  url: string;
  file: string;
  line: number;
  snippet: string;
}

export interface CodeFinding {
  id: string;
  title: string;
  severity: Severity;
  category:
    | "secrets"
    | "command-injection"
    | "code-execution"
    | "xss"
    | "sql-injection"
    | "ssrf"
    | "insecure-config"
    | "weak-crypto";
  file: string;
  line: number;
  snippet: string;
  explanation: string;
  searchQueryHint: string;
}

export interface WorkspaceScanResult {
  rootPath: string;
  totalFilesScanned: number;
  dependencies: DependencyInfo[];
  domains: DiscoveredDomain[];
  codeFindings: CodeFinding[];
}

export interface SourceEvidence {
  title: string;
  url: string;
  snippet: string;
  lane: EvidenceLane;
  verification: VerificationBadge;
}

export interface ActionableFix {
  immediate: string;
  remediation: string;
  verify: string;
  codePatch?: string;
  aiFixPrompt?: string;
}

export interface ThreatFinding {
  id: string;
  title: string;
  severity: Severity;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  category: string;
  target: string;
  riskAssessment: string;
  evidence: SourceEvidence[];
  actionableFix: ActionableFix;
}

export interface ThreatPlaybook {
  immediateContainment: string[];
  remediationSteps: string[];
  verificationChecks: string[];
}

export interface ThreatReport {
  generatedAt: string;
  mode: InvestigationMode;
  targetSummary: string;
  overallRiskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  executiveSummary: string;
  scanStats?: {
    filesScanned: number;
    dependenciesFound: number;
    domainsExtracted: number;
    codeSinksFound: number;
  };
  findings: ThreatFinding[];
  sources: SourceEvidence[];
  playbook: ThreatPlaybook;
  masterFixPrompt?: string;
  engines: {
    tinyfish: boolean;
    gemini: boolean;
    geminiNote?: string;
  };
}

export interface VirtualFileInput {
  path: string;
  content: string;
}

