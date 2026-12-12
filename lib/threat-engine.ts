import { GoogleGenAI } from "@google/genai";
import { getTinyFishClient } from "./tinyfish";
import { scanVirtualFiles, scanWorkspaceDirectory } from "./workspace-scanner";
import type {
  ActionableFix,
  EvidenceLane,
  InvestigationMode,
  Severity,
  SourceEvidence,
  ThreatFinding,
  ThreatReport,
  VerificationBadge,
  VirtualFileInput,
  WorkspaceScanResult,
} from "./types";

export interface InvestigateRequest {
  mode: InvestigationMode;
  query?: string;
  workspacePath?: string;
  githubUrl?: string;
  virtualFiles?: VirtualFileInput[];
  enableDeepBrowser?: boolean;
}

export type StreamProgressEvent =
  | { type: "status"; step: string; detail: string }
  | { type: "streaming_url"; url: string }
  | { type: "agent_progress"; purpose: string }
  | { type: "report"; report: ThreatReport }
  | { type: "error"; message: string };

interface RawIntelItem {
  title: string;
  url: string;
  snippet: string;
  lane: EvidenceLane;
  verification: VerificationBadge;
  fetchedExcerpt?: string;
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 28,
  HIGH: 18,
  MEDIUM: 10,
  LOW: 4,
  INFO: 1,
};

function inferVerification(url: string, text: string, lane: EvidenceLane): VerificationBadge {
  const lower = `${url} ${text}`.toLowerCase();
  if (lower.includes("cisa.gov/known-exploited") || lower.includes("active exploitation") || lower.includes("exploited in the wild")) {
    return "Active Exploitation";
  }
  if (lower.includes("nvd.nist.gov") || lower.includes("github.com/advisories") || lower.includes("cve.org") || lane === "official-advisory") {
    return "Official Advisory";
  }
  if (lower.includes("poc") || lower.includes("exploit-db") || lane === "exploit-intel") {
    return "PoC Observed";
  }
  if (lane === "domain-intel") {
    return "Domain Intel";
  }
  return "Official Advisory";
}

function cleanDomainInput(raw: string): string {
  const trimmed = raw.trim();
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
  }
}

function parseGitHubRepo(rawUrl: string): { owner: string; repo: string } | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (!parsed.hostname.includes("github.com")) return null;
    const parts = parsed.pathname.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    return { owner: parts[0], repo: parts[1].replace(/\.git$/, "") };
  } catch {
    return null;
  }
}

async function fetchGitHubManifests(
  githubUrl: string,
  emit: (event: StreamProgressEvent) => void
): Promise<WorkspaceScanResult | null> {
  const parsed = parseGitHubRepo(githubUrl);
  if (!parsed) {
    throw new Error("Invalid GitHub repository URL. Example: https://github.com/owner/repo");
  }

  emit({
    type: "status",
    step: "workspace",
    detail: `Fetching repository files for ${parsed.owner}/${parsed.repo} via TinyFish...`,
  });

  const tf = getTinyFishClient();
  const candidates = [
    `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/main/package.json`,
    `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/master/package.json`,
    `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/main/requirements.txt`,
    `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/main/README.md`,
  ];

  const fetched = await tf.fetch.getContents({ urls: candidates, format: "markdown" });
  const virtualFiles: VirtualFileInput[] = [];

  for (const item of fetched.results) {
    if (typeof item.text === "string" && item.text.trim()) {
      const fileName = item.url.split("/").pop() || "file.txt";
      virtualFiles.push({ path: fileName, content: item.text });
    }
  }

  if (virtualFiles.length === 0) {
    // Fallback to TinyFish search about the repository
    return scanVirtualFiles(`github:${parsed.owner}/${parsed.repo}`, []);
  }

  return scanVirtualFiles(`github:${parsed.owner}/${parsed.repo}`, virtualFiles);
}

async function gatherTinyFishIntel(
  queries: Array<{ query: string; lane: EvidenceLane }>,
  emit: (event: StreamProgressEvent) => void
): Promise<{ intel: RawIntelItem[]; tinyfishOk: boolean }> {
  const tf = getTinyFishClient();
  const intel: RawIntelItem[] = [];
  const seenUrls = new Set<string>();

  emit({
    type: "status",
    step: "search",
    detail: `Running ${queries.length} parallel TinyFish live intelligence searches...`,
  });

  const searchSettled = await Promise.allSettled(
    queries.map(async (q) => ({
      lane: q.lane,
      res: await tf.search.query({ query: q.query }),
    }))
  );

  let anySuccess = false;
  for (const outcome of searchSettled) {
    if (outcome.status !== "fulfilled") continue;
    anySuccess = true;
    const { lane, res } = outcome.value;
    for (const r of res.results.slice(0, 3)) {
      if (seenUrls.has(r.url)) continue;
      seenUrls.add(r.url);
      intel.push({
        title: r.title,
        url: r.url,
        snippet: r.snippet,
        lane,
        verification: inferVerification(r.url, `${r.title} ${r.snippet}`, lane),
      });
    }
  }

  const urlsToFetch = intel.slice(0, 4).map((i) => i.url);
  if (urlsToFetch.length > 0) {
    emit({
      type: "status",
      step: "fetch",
      detail: `Extracting full advisory & threat evidence from ${urlsToFetch.length} live sources...`,
    });
    try {
      const fetched = await tf.fetch.getContents({
        urls: urlsToFetch,
        format: "markdown",
      });
      const excerptByUrl = new Map<string, string>();
      for (const r of fetched.results) {
        if (typeof r.text === "string" && r.text.trim()) {
          excerptByUrl.set(r.url, r.text.slice(0, 1400));
        }
      }
      for (const item of intel) {
        const excerpt = excerptByUrl.get(item.url);
        if (excerpt) {
          item.fetchedExcerpt = excerpt;
          item.verification = inferVerification(
            item.url,
            `${item.title} ${excerpt.slice(0, 500)}`,
            item.lane
          );
        }
      }
    } catch {
      // Search snippets still remain intact if fetch fails for a host
    }
  }

  return { intel, tinyfishOk: anySuccess };
}

async function runOptionalBrowserAgent(
  targetUrl: string,
  goal: string,
  emit: (event: StreamProgressEvent) => void
): Promise<string | null> {
  const tf = getTinyFishClient();
  emit({
    type: "status",
    step: "browser",
    detail: `Launching live TinyFish browser inspection for ${targetUrl}...`,
  });

  try {
    const stream = await tf.agent.stream({
      url: targetUrl,
      goal,
      browser_profile: "lite",
      agent_config: { max_steps: 12, max_duration_seconds: 60 },
    });

    let resultText: string | null = null;
    for await (const event of stream) {
      if (event.type === "STREAMING_URL") {
        emit({ type: "streaming_url", url: event.streaming_url });
      } else if (event.type === "PROGRESS") {
        emit({ type: "agent_progress", purpose: event.purpose });
      } else if (event.type === "COMPLETE" && event.status === "COMPLETED") {
        resultText = JSON.stringify(event.result ?? {});
      }
    }
    return resultText;
  } catch {
    return null;
  }
}

const REPORT_SCHEMA = {
  type: "object",
  properties: {
    executiveSummary: { type: "string" },
    overallRiskScore: { type: "number" },
    riskLevel: { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
    findings: {
      type: "array",
      items: {
        type: "object",
        properties: {
          title: { type: "string" },
          severity: { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] },
          confidence: { type: "string", enum: ["HIGH", "MEDIUM", "LOW"] },
          category: { type: "string" },
          target: { type: "string" },
          riskAssessment: { type: "string" },
          sourceUrls: { type: "array", items: { type: "string" } },
          immediate: { type: "string" },
          remediation: { type: "string" },
          verify: { type: "string" },
          codePatch: { type: "string" },
          aiFixPrompt: { type: "string" },
        },
        required: [
          "title",
          "severity",
          "confidence",
          "category",
          "target",
          "riskAssessment",
          "immediate",
          "remediation",
          "verify",
        ],
      },
    },
    playbook: {
      type: "object",
      properties: {
        immediateContainment: { type: "array", items: { type: "string" } },
        remediationSteps: { type: "array", items: { type: "string" } },
        verificationChecks: { type: "array", items: { type: "string" } },
      },
      required: ["immediateContainment", "remediationSteps", "verificationChecks"],
    },
    masterFixPrompt: { type: "string" },
  },
  required: ["executiveSummary", "overallRiskScore", "riskLevel", "findings", "playbook"],
};

interface GeminiCorrelatedShape {
  executiveSummary: string;
  overallRiskScore: number;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  findings: Array<{
    title: string;
    severity: Severity;
    confidence: "HIGH" | "MEDIUM" | "LOW";
    category: string;
    target: string;
    riskAssessment: string;
    sourceUrls?: string[];
    immediate: string;
    remediation: string;
    verify: string;
    codePatch?: string;
    aiFixPrompt?: string;
  }>;
  playbook: {
    immediateContainment: string[];
    remediationSteps: string[];
    verificationChecks: string[];
  };
  masterFixPrompt?: string;
}

async function synthesizeWithGemini(
  mode: InvestigationMode,
  targetSummary: string,
  scanResult: WorkspaceScanResult | null,
  intel: RawIntelItem[],
  browserFinding: string | null
): Promise<{ parsed: GeminiCorrelatedShape | null; geminiNote?: string }> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    return { parsed: null, geminiNote: "GEMINI_API_KEY not configured; used deterministic correlator." };
  }

  try {
    const ai = new GoogleGenAI({ apiKey });
    const promptPayload = {
      mode,
      targetSummary,
      workspaceScan: scanResult
        ? {
            filesScanned: scanResult.totalFilesScanned,
            dependencies: scanResult.dependencies.slice(0, 25),
            domainsFoundInCode: scanResult.domains.slice(0, 15),
            codeFindings: scanResult.codeFindings.slice(0, 20),
          }
        : null,
      liveTinyFishIntelligence: intel.map((i) => ({
        title: i.title,
        url: i.url,
        verification: i.verification,
        snippet: i.snippet,
        excerpt: i.fetchedExcerpt?.slice(0, 700),
      })),
      liveBrowserInspection: browserFinding,
    };

    const prompt = `You are a Principal Security Engineer & Threat Intelligence Analyst.
Correlate the workspace scan findings (if provided) with the live TinyFish threat intelligence and produce an evidence-backed threat report.
Rules:
1. Only cite URLs that actually appear in liveTinyFishIntelligence.
2. For workspace code findings, keep exact file paths and line numbers in "target" (e.g. "app/api/route.ts:42") and provide concrete "codePatch" fixes.
3. For CVE/domain/threat findings, correlate official advisories, active exploitation status, and blast radius.
4. Keep riskAssessment factual, concise, and backed by the provided evidence.
5. Make every actionable fix specific (commands, WAF/CSP rules, or patched code).
6. ONLY when mode === "workspace", write "aiFixPrompt" for each finding and "masterFixPrompt" for the whole report as clear, step-by-step instructions that a non-coder can copy-paste into their AI coding assistant (Cursor, Claude, Antigravity, Codex, or ChatGPT) to fix their codebase. When mode is "domain", "cve", or "threat", omit "aiFixPrompt" and "masterFixPrompt" (never tell the user to edit an external website like youtube.com).
7. When mode === "domain", evaluate whether the domain itself is a legitimate trusted platform (e.g. youtube.com, github.com -> LOW risk) vs actually suspicious/malicious, and frame recommendations around protecting the user's network, browser, or app rather than modifying the external site.

INPUT DATA:
${JSON.stringify(promptPayload)}`;

    const interaction = await ai.interactions.create({
      model: "gemini-4-hydrogen",
      input: prompt,
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: REPORT_SCHEMA,
      },
    });

    if (!interaction.output_text) {
      return { parsed: null, geminiNote: "Gemini returned empty output; used deterministic correlator." };
    }
    const parsed = JSON.parse(interaction.output_text) as GeminiCorrelatedShape;
    return { parsed };
  } catch (error) {
    const msg = error instanceof Error ? error.message : "Gemini request failed";
    return {
      parsed: null,
      geminiNote: `Gemini unavailable (${msg.slice(0, 120)}); used deterministic correlator.`,
    };
  }
}

function buildSingleFindingAiPrompt(params: {
  title: string;
  severity: Severity;
  target: string;
  riskAssessment: string;
  remediation: string;
  verify: string;
  codePatch?: string;
}): string {
  const patchHint = params.codePatch
    ? `\n\nSuggested secure pattern:\n\`\`\`ts\n${params.codePatch}\n\`\`\``
    : "";
  return `Please fix this [${params.severity}] security issue in my project without breaking existing features:

- Issue: ${params.title}
- Location / Target: ${params.target}
- Why it's risky: ${params.riskAssessment}
- Required fix: ${params.remediation}${patchHint}

After making the change:
1. Verify it using: ${params.verify}
2. Run lint/type-check/tests so the app still builds cleanly.
3. Explain what you changed in simple, non-technical language.`;
}

function buildMasterAiFixPrompt(
  targetSummary: string,
  findings: ThreatFinding[],
  playbook: ThreatReport["playbook"]
): string {
  if (findings.length === 0) {
    return `Review the project at "${targetSummary}" for any remaining security best practices (input validation, environment secrets, dependency updates, and security headers), run tests/build, and summarize the status in simple English.`;
  }

  const ordered = [...findings].sort(
    (a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]
  );

  const issueLines = ordered.slice(0, 8).map((f, idx) => {
    const patch = f.actionableFix.codePatch
      ? `\n   Suggested pattern: ${f.actionableFix.codePatch.replace(/\n/g, " ")}`
      : "";
    return `${idx + 1}. [${f.severity}] ${f.title} (${f.target})
   - Risk: ${f.riskAssessment}
   - Fix: ${f.actionableFix.remediation}${patch}
   - Verify: ${f.actionableFix.verify}`;
  });

  return `You are my security-focused AI software engineer. Please fix the following security vulnerabilities found in "${targetSummary}" in priority order without breaking existing functionality:

${issueLines.join("\n\n")}

Additional defensive steps to apply if applicable:
${playbook.remediationSteps.map((s) => `- ${s}`).join("\n")}

Rules for your changes:
1. Keep changes minimal, clean, and backwards-compatible with my app.
2. Never hardcode API keys or secrets in code — keep them in .env.local.
3. After fixing everything, run type-checking, linting, and tests to confirm nothing broke.
4. Give me a simple, plain-English summary of each fix you made.`;
}

function buildFixForCodeCategory(category: string, target: string, title: string, riskAssessment: string): ActionableFix {
  let base: Omit<ActionableFix, "aiFixPrompt">;
  switch (category) {
    case "secrets":
      base = {
        immediate: `Revoke and rotate the exposed credential found in ${target} immediately.`,
        remediation: "Move secrets into environment variables (.env.local / secret manager) and purge from git history.",
        verify: "Re-run workspace scan and confirm zero secret matches.",
        codePatch: `const apiKey = process.env.SERVICE_API_KEY;\nif (!apiKey) throw new Error("Missing SERVICE_API_KEY");`,
      };
      break;
    case "command-injection":
      base = {
        immediate: "Disable or restrict the endpoint/script invoking shell commands from dynamic input.",
        remediation: "Replace exec/execSync shell strings with execFile/spawn using an argument array and strict allowlist.",
        verify: "Test payload with shell metacharacters (e.g. '; id') and confirm it is rejected or treated literally.",
        codePatch: `import { execFileSync } from "node:child_process";\nexecFileSync("git", ["status", "--short"], { shell: false });`,
      };
      break;
    case "ssrf":
      base = {
        immediate: "Enforce an explicit hostname allowlist on outbound server fetches.",
        remediation: "Validate parsed URL protocol (https: only) and block private/loopback/metadata IP ranges (169.254.169.254, 10.0.0.0/8).",
        verify: "Confirm requests to http://169.254.169.254 or http://127.0.0.1 return 400 Bad Request.",
        codePatch: `const parsed = new URL(inputUrl);\nif (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {\n  throw new Error("Blocked outbound host");\n}`,
      };
      break;
    case "sql-injection":
      base = {
        immediate: "Block unparameterized query endpoints behind WAF/auth until patched.",
        remediation: "Convert interpolated SQL strings into parameterized queries or ORM prepared statements.",
        verify: "Run query with single-quote payload and confirm bound parameter handling.",
        codePatch: `await db.query("SELECT * FROM items WHERE id = $1", [itemId]);`,
      };
      break;
    case "xss":
      base = {
        immediate: "Add strict Content-Security-Policy (CSP) headers without unsafe-inline.",
        remediation: "Render escaped React JSX nodes or sanitize HTML with DOMPurify before rendering.",
        verify: "Inspect rendered DOM with '<img src=x onerror=alert(1)>' and verify script does not execute.",
      };
      break;
    default:
      base = {
        immediate: `Audit usage at ${target} and restrict untrusted input paths.`,
        remediation: "Apply secure defaults (TLS verification enabled, SHA-256+, or strict input validation).",
        verify: "Re-scan the workspace and run security regression tests.",
      };
  }
  return {
    ...base,
    aiFixPrompt: buildSingleFindingAiPrompt({
      title,
      severity: "HIGH",
      target,
      riskAssessment,
      remediation: base.remediation,
      verify: base.verify,
      codePatch: base.codePatch,
    }),
  };
}

function buildDeterministicReport(
  mode: InvestigationMode,
  targetSummary: string,
  scanResult: WorkspaceScanResult | null,
  intel: RawIntelItem[],
  tinyfishOk: boolean,
  geminiNote?: string
): ThreatReport {
  const sources: SourceEvidence[] = intel.map((i) => ({
    title: i.title,
    url: i.url,
    snippet: (i.fetchedExcerpt || i.snippet).slice(0, 320),
    lane: i.lane,
    verification: i.verification,
  }));

  const findings: ThreatFinding[] = [];

  if (scanResult) {
    for (const cf of scanResult.codeFindings) {
      const matchingSources = sources
        .filter((s) =>
          s.title.toLowerCase().includes(cf.category.split("-")[0]) ||
          s.snippet.toLowerCase().includes(cf.category.split("-")[0])
        )
        .slice(0, 2);

      findings.push({
        id: cf.id,
        title: cf.title,
        severity: cf.severity,
        confidence: "HIGH",
        category: cf.category,
        target: `${cf.file}:${cf.line}`,
        riskAssessment: `${cf.explanation} Detected snippet: ${cf.snippet}`,
        evidence: matchingSources.length > 0 ? matchingSources : sources.slice(0, 1),
        actionableFix: buildFixForCodeCategory(
          cf.category,
          `${cf.file}:${cf.line}`,
          cf.title,
          `${cf.explanation} Detected snippet: ${cf.snippet}`
        ),
      });
    }

    for (const dom of scanResult.domains.slice(0, 4)) {
      const matching = sources.filter(
        (s) => s.url.includes(dom.domain) || s.snippet.toLowerCase().includes(dom.domain)
      );
      const domSeverity: Severity = matching.some((m) => m.verification === "Active Exploitation")
        ? "HIGH"
        : "INFO";
      const domRisk = `Code makes outbound references to ${dom.domain}. Verify domain ownership, TLS pinning, and data egress policy.`;
      const domFix = {
        immediate: `Confirm ${dom.domain} is an approved third-party service in your egress allowlist.`,
        remediation: "Pin expected hosts in environment config and validate responses.",
        verify: `Check DNS/network logs for unexpected requests to ${dom.domain}.`,
      };
      findings.push({
        id: `domain-${dom.domain}-${dom.line}`,
        title: `External domain referenced in code: ${dom.domain}`,
        severity: domSeverity,
        confidence: "MEDIUM",
        category: "outbound-domain",
        target: `${dom.file}:${dom.line} (${dom.url})`,
        riskAssessment: domRisk,
        evidence: matching.length > 0 ? matching : sources.slice(0, 2),
        actionableFix: {
          ...domFix,
          aiFixPrompt: buildSingleFindingAiPrompt({
            title: `External domain referenced in code: ${dom.domain}`,
            severity: domSeverity,
            target: `${dom.file}:${dom.line}`,
            riskAssessment: domRisk,
            remediation: domFix.remediation,
            verify: domFix.verify,
          }),
        },
      });
    }
  }

  if (findings.length === 0 && sources.length > 0) {
    for (let idx = 0; idx < Math.min(sources.length, 6); idx++) {
      const src = sources[idx];
      const text = `${src.title} ${src.snippet}`.toLowerCase();
      const severity: Severity =
        src.verification === "Active Exploitation" || text.includes("critical") || text.includes("rce")
          ? "CRITICAL"
          : text.includes("high") || text.includes("exploit") || text.includes("phishing")
            ? "HIGH"
            : text.includes("medium")
              ? "MEDIUM"
              : "LOW";

      const fix = {
        immediate: "Review affected endpoints/versions and apply temporary WAF or network isolation if exposed.",
        remediation: "Follow the vendor advisory linked in evidence to upgrade or patch affected components.",
        verify: "Re-scan target or verify patched package versions in lockfile.",
      };
      findings.push({
        id: `intel-${idx}`,
        title: src.title,
        severity,
        confidence: src.verification === "Official Advisory" || src.verification === "Active Exploitation" ? "HIGH" : "MEDIUM",
        category: mode === "domain" ? "domain-intel" : "live-advisory",
        target: targetSummary,
        riskAssessment: src.snippet,
        evidence: [src],
        actionableFix: {
          ...fix,
          ...(mode === "workspace"
            ? {
                aiFixPrompt: buildSingleFindingAiPrompt({
                  title: src.title,
                  severity,
                  target: targetSummary,
                  riskAssessment: src.snippet,
                  remediation: fix.remediation,
                  verify: fix.verify,
                }),
              }
            : {}),
        },
      });
    }
  }

  const rawScore = findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0);
  const overallRiskScore = Math.min(100, Math.max(findings.length > 0 ? 15 : 5, rawScore));
  const riskLevel =
    overallRiskScore >= 75
      ? "CRITICAL"
      : overallRiskScore >= 50
        ? "HIGH"
        : overallRiskScore >= 25
          ? "MEDIUM"
          : "LOW";

  const playbook = {
    immediateContainment: [
      "Rotate any credentials flagged in source files and restrict outbound calls to unverified domains.",
      "Apply temporary WAF/egress rules for exposed endpoints tied to critical advisories.",
    ],
    remediationSteps: [
      "Upgrade affected dependencies to vendor-patched versions and re-lock dependencies.",
      "Replace unsafe code sinks (exec, eval, raw SQL, unvalidated fetch) with parameterized/allowlisted helpers.",
    ],
    verificationChecks: [
      "Re-run SentinelFish workspace scan and confirm zero CRITICAL/HIGH code sinks remain.",
      "Verify deployed dependency tree via `npm audit` or lockfile diff.",
    ],
  };

  return {
    generatedAt: new Date().toISOString(),
    mode,
    targetSummary,
    overallRiskScore,
    riskLevel,
    executiveSummary:
      scanResult
        ? `Scanned ${scanResult.totalFilesScanned} workspace files (${scanResult.dependencies.length} dependencies, ${scanResult.domains.length} external domains, ${scanResult.codeFindings.length} code sinks) and correlated against ${sources.length} live TinyFish threat intelligence sources.`
        : `Collected and correlated ${sources.length} live TinyFish threat intelligence sources for "${targetSummary}".`,
    scanStats: scanResult
      ? {
          filesScanned: scanResult.totalFilesScanned,
          dependenciesFound: scanResult.dependencies.length,
          domainsExtracted: scanResult.domains.length,
          codeSinksFound: scanResult.codeFindings.length,
        }
      : undefined,
    findings,
    sources,
    playbook,
    ...(mode === "workspace"
      ? { masterFixPrompt: buildMasterAiFixPrompt(targetSummary, findings, playbook) }
      : {}),
    engines: {
      tinyfish: tinyfishOk,
      gemini: false,
      geminiNote,
    },
  };
}

/**
 * Runs a full investigation across workspace scanning, TinyFish live threat intel,
 * optional live browser inspection, and Gemini correlation.
 */
export async function runInvestigation(
  req: InvestigateRequest,
  emit: (event: StreamProgressEvent) => void = () => {}
): Promise<ThreatReport> {
  let scanResult: WorkspaceScanResult | null = null;
  let targetSummary = req.query?.trim() || "";
  const queries: Array<{ query: string; lane: EvidenceLane }> = [];
  let browserTargetUrl: string | null = null;
  let browserGoal = "";

  if (req.mode === "workspace") {
    if (req.virtualFiles && req.virtualFiles.length > 0) {
      emit({
        type: "status",
        step: "workspace",
        detail: `Scanning ${req.virtualFiles.length} uploaded workspace files...`,
      });
      scanResult = scanVirtualFiles("uploaded-workspace", req.virtualFiles);
      targetSummary = `Uploaded Workspace (${req.virtualFiles.length} files)`;
    } else if (req.githubUrl?.trim()) {
      scanResult = await fetchGitHubManifests(req.githubUrl, emit);
      targetSummary = req.githubUrl.trim();
    } else if (req.workspacePath?.trim()) {
      emit({
        type: "status",
        step: "workspace",
        detail: `Scanning local workspace at ${req.workspacePath.trim()}...`,
      });
      scanResult = await scanWorkspaceDirectory(req.workspacePath.trim());
      targetSummary = scanResult.rootPath;
    } else {
      throw new Error("Provide a local workspacePath, githubUrl, or uploaded files.");
    }

    if (scanResult) {
      const topDeps = scanResult.dependencies.filter((d) => !d.isDev).slice(0, 3);
      for (const dep of topDeps) {
        queries.push({
          query: `${dep.name} ${dep.version} CVE security advisory vulnerability`,
          lane: "official-advisory",
        });
      }
      for (const dom of scanResult.domains.slice(0, 2)) {
        queries.push({
          query: `${dom.domain} security threat phishing malware reputation`,
          lane: "domain-intel",
        });
      }
      for (const cf of scanResult.codeFindings.slice(0, 2)) {
        queries.push({
          query: cf.searchQueryHint,
          lane: "exploit-intel",
        });
      }
      if (queries.length === 0) {
        queries.push({
          query: `${pathLabel(scanResult.rootPath)} npm security advisory CVE`,
          lane: "official-advisory",
        });
      }
      if (scanResult.domains[0]) {
        browserTargetUrl = scanResult.domains[0].url;
        browserGoal = `Inspect ${scanResult.domains[0].url} safely. Summarize page purpose, any redirect chain, login forms, or suspicious indicators as JSON: {"title": str, "redirects": bool, "hasLoginForm": bool, "riskSignals": [str]}`;
      }
    }
  } else if (req.mode === "domain") {
    if (!targetSummary) throw new Error("Domain or URL is required.");
    const domain = cleanDomainInput(targetSummary);
    const fullUrl = /^https?:\/\//i.test(targetSummary) ? targetSummary : `https://${domain}`;
    targetSummary = domain;

    queries.push(
      { query: `"${domain}" phishing malware threat intelligence report`, lane: "domain-intel" },
      { query: `site:urlscan.io "${domain}" OR site:virustotal.com "${domain}"`, lane: "domain-intel" },
      { query: `"${domain}" certificate transparency crt.sh OR whois suspicious`, lane: "exploit-intel" }
    );
    browserTargetUrl = fullUrl;
    browserGoal = `Inspect ${fullUrl} safely without submitting credentials. Extract final URL after redirects, page title, brand impersonation cues, login/payment forms, and external script domains as JSON: {"finalUrl": str, "title": str, "impersonationRisk": str, "hasLoginForm": bool, "suspiciousSignals": [str]}`;
  } else if (req.mode === "cve") {
    if (!targetSummary) throw new Error("CVE ID or vulnerability keyword is required.");
    queries.push(
      { query: `${targetSummary} site:nvd.nist.gov OR site:cisa.gov OR site:github.com/advisories`, lane: "official-advisory" },
      { query: `${targetSummary} vendor security advisory patch fixed version`, lane: "vendor-patch" },
      { query: `${targetSummary} exploit PoC active exploitation analysis`, lane: "exploit-intel" }
    );
    browserTargetUrl = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(targetSummary.toUpperCase())}`;
    browserGoal = `Extract CVSS score, affected software/versions, published date, and remediation references from this advisory as JSON: {"cvss": str, "affected": [str], "summary": str, "references": [str]}`;
  } else {
    if (!targetSummary) throw new Error("Threat topic is required.");
    queries.push(
      { query: `${targetSummary} cybersecurity advisory CISA CVE`, lane: "official-advisory" },
      { query: `${targetSummary} threat research IOCs TTPs mitigation`, lane: "exploit-intel" },
      { query: `${targetSummary} vendor patch remediation`, lane: "vendor-patch" }
    );
  }

  const { intel, tinyfishOk } = await gatherTinyFishIntel(queries, emit);

  let browserFinding: string | null = null;
  if (req.enableDeepBrowser && browserTargetUrl) {
    browserFinding = await runOptionalBrowserAgent(browserTargetUrl, browserGoal, emit);
  }

  emit({
    type: "status",
    step: "correlate",
    detail: "Correlating workspace scan and live intelligence into threat report...",
  });

  const { parsed: geminiResult, geminiNote } = await synthesizeWithGemini(
    req.mode,
    targetSummary,
    scanResult,
    intel,
    browserFinding
  );

  if (!geminiResult) {
    const fallback = buildDeterministicReport(
      req.mode,
      targetSummary,
      scanResult,
      intel,
      tinyfishOk,
      geminiNote
    );
    emit({ type: "report", report: fallback });
    return fallback;
  }

  const allSources: SourceEvidence[] = intel.map((i) => ({
    title: i.title,
    url: i.url,
    snippet: (i.fetchedExcerpt || i.snippet).slice(0, 320),
    lane: i.lane,
    verification: i.verification,
  }));
  const sourceByUrl = new Map(allSources.map((s) => [s.url, s]));

  const findings: ThreatFinding[] = geminiResult.findings.map((f, idx) => ({
    id: `finding-${idx}`,
    title: f.title,
    severity: f.severity,
    confidence: f.confidence,
    category: f.category,
    target: f.target,
    riskAssessment: f.riskAssessment,
    evidence: (f.sourceUrls ?? [])
      .map((u) => sourceByUrl.get(u))
      .filter((s): s is SourceEvidence => Boolean(s)),
    actionableFix: {
      immediate: f.immediate,
      remediation: f.remediation,
      verify: f.verify,
      codePatch: f.codePatch,
      ...(req.mode === "workspace"
        ? {
            aiFixPrompt:
              f.aiFixPrompt?.trim() ||
              buildSingleFindingAiPrompt({
                title: f.title,
                severity: f.severity,
                target: f.target,
                riskAssessment: f.riskAssessment,
                remediation: f.remediation,
                verify: f.verify,
                codePatch: f.codePatch,
              }),
          }
        : {}),
    },
  }));

  const report: ThreatReport = {
    generatedAt: new Date().toISOString(),
    mode: req.mode,
    targetSummary,
    overallRiskScore: Math.max(0, Math.min(100, Math.round(geminiResult.overallRiskScore))),
    riskLevel: geminiResult.riskLevel,
    executiveSummary: geminiResult.executiveSummary,
    scanStats: scanResult
      ? {
          filesScanned: scanResult.totalFilesScanned,
          dependenciesFound: scanResult.dependencies.length,
          domainsExtracted: scanResult.domains.length,
          codeSinksFound: scanResult.codeFindings.length,
        }
      : undefined,
    findings,
    sources: allSources,
    playbook: geminiResult.playbook,
    ...(req.mode === "workspace"
      ? {
          masterFixPrompt:
            geminiResult.masterFixPrompt?.trim() ||
            buildMasterAiFixPrompt(targetSummary, findings, geminiResult.playbook),
        }
      : {}),
    engines: {
      tinyfish: tinyfishOk,
      gemini: true,
    },
  };

  emit({ type: "report", report });
  return report;
}

function pathLabel(p: string): string {
  const parts = p.split("/").filter(Boolean);
  return parts[parts.length - 1] || "javascript";
}
