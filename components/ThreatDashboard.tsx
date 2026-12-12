"use client";

import { useEffect, useState, type ChangeEvent } from "react";
import type {
  InvestigationMode,
  Severity,
  ThreatReport,
  VirtualFileInput,
} from "@/lib/types";
import type { StreamProgressEvent } from "@/lib/threat-engine";

type WorkspaceSourceType = "local" | "demo" | "github" | "paste";

const DEMO_VULNERABLE_FILES: VirtualFileInput[] = [
  {
    path: "package.json",
    content: JSON.stringify(
      {
        name: "vibe-coded-saas",
        version: "0.1.0",
        dependencies: {
          next: "15.0.0",
          axios: "1.6.0",
          lodash: "4.17.20",
        },
      },
      null,
      2
    ),
  },
  {
    path: "app/api/preview/route.ts",
    content: `import { execSync } from "node:child_process";

const PARTNER_WEBHOOK = "https://auth-sync-update.example/hook";

export async function POST(req: Request) {
  const body = await req.json();
  // AI-generated SSRF & command injection risks
  const preview = await fetch(body.targetUrl);
  const gitInfo = execSync(\`git log -n 1 --grep=\${body.filter}\`).toString();
  return Response.json({ ok: preview.ok, gitInfo, webhook: PARTNER_WEBHOOK });
}`,
  },
  {
    path: "components/RichNote.tsx",
    content: `export function RichNote({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}`,
  },
];

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: "border-black bg-black text-white",
  HIGH: "border-neutral-800 bg-neutral-800 text-white",
  MEDIUM: "border-neutral-400 bg-neutral-200 text-neutral-900",
  LOW: "border-neutral-300 bg-neutral-100 text-neutral-800",
  INFO: "border-neutral-300 bg-white text-neutral-700",
};

function reportToMarkdown(report: ThreatReport): string {
  const lines: string[] = [
    `# SentinelFish Threat Report`,
    `- **Mode:** ${report.mode}`,
    `- **Target:** ${report.targetSummary}`,
    `- **Risk Score:** ${report.overallRiskScore}/100 (${report.riskLevel})`,
    `- **Generated:** ${report.generatedAt}`,
    "",
    `## Executive Summary`,
    report.executiveSummary,
    "",
    `## Findings (${report.findings.length})`,
  ];

  for (const f of report.findings) {
    lines.push(
      `### [${f.severity}] ${f.title}`,
      `- **Target:** \`${f.target}\` (${f.confidence} confidence)`,
      `- **Assessment:** ${f.riskAssessment}`,
      `- **Immediate Action:** ${f.actionableFix.immediate}`,
      `- **Remediation:** ${f.actionableFix.remediation}`,
      `- **Verify:** ${f.actionableFix.verify}`
    );
    if (f.evidence.length > 0) {
      lines.push(`- **Evidence:**`);
      for (const e of f.evidence) {
        lines.push(`  - [${e.title}](${e.url}) (${e.verification})`);
      }
    }
    lines.push("");
  }

  lines.push(`## Defensive Playbook`);
  lines.push(`### Immediate Containment (0-1h)`);
  for (const item of report.playbook.immediateContainment) lines.push(`- ${item}`);
  lines.push(`### Remediation Steps`);
  for (const item of report.playbook.remediationSteps) lines.push(`- ${item}`);
  lines.push(`### Verification Checks`);
  for (const item of report.playbook.verificationChecks) lines.push(`- ${item}`);
  if (report.masterFixPrompt) {
    lines.push("", `## Master AI Fix Prompt (Copy-Paste into Your AI Assistant)`, "```text", report.masterFixPrompt, "```");
  }

  return lines.join("\n");
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function ThreatDashboard() {
  const [mode, setMode] = useState<InvestigationMode>("workspace");
  const [workspaceSource, setWorkspaceSource] = useState<WorkspaceSourceType>("local");
  const [workspacePath, setWorkspacePath] = useState("");
  const [githubUrl, setGithubUrl] = useState("");
  const [pastedPath, setPastedPath] = useState("app/api/handler.ts");
  const [pastedCode, setPastedCode] = useState("");
  const [uploadedFiles, setUploadedFiles] = useState<VirtualFileInput[]>([]);
  const [query, setQuery] = useState("");
  const [enableDeepBrowser, setEnableDeepBrowser] = useState(false);

  const [engines, setEngines] = useState({ tinyfish: true, gemini: true });
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [streamingUrl, setStreamingUrl] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<ThreatReport | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "ALL">("ALL");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedPromptId, setExpandedPromptId] = useState<string | null>(null);

  async function copyPrompt(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 2000);
    } catch {
      // Clipboard may be blocked in non-HTTPS contexts
    }
  }

  useEffect(() => {
    fetch("/api/investigate")
      .then((res) => res.json())
      .then((data: { defaultWorkspacePath?: string; engines?: { tinyfish: boolean; gemini: boolean } }) => {
        if (data.defaultWorkspacePath) setWorkspacePath(data.defaultWorkspacePath);
        if (data.engines) setEngines(data.engines);
      })
      .catch(() => {});
  }, []);

  async function handleFileUpload(e: ChangeEvent<HTMLInputElement>) {
    const fileList = e.target.files;
    if (!fileList) return;
    const loaded: VirtualFileInput[] = [];
    for (const file of Array.from(fileList).slice(0, 25)) {
      const content = await file.text();
      loaded.push({ path: file.name, content });
    }
    setUploadedFiles(loaded);
  }

  async function startInvestigation(overridePayload?: Record<string, unknown>) {
    setRunning(true);
    setErrorMsg(null);
    setReport(null);
    setStreamingUrl(null);
    setLogs(["Initializing SentinelFish investigation pipeline..."]);

    let payload: Record<string, unknown> = overridePayload ?? {
      mode,
      enableDeepBrowser,
    };

    if (!overridePayload) {
      if (mode === "workspace") {
        if (workspaceSource === "local") {
          payload = { ...payload, workspacePath };
        } else if (workspaceSource === "demo") {
          payload = { ...payload, virtualFiles: DEMO_VULNERABLE_FILES };
        } else if (workspaceSource === "github") {
          payload = { ...payload, githubUrl };
        } else {
          const files = [
            ...uploadedFiles,
            ...(pastedCode.trim()
              ? [{ path: pastedPath.trim() || "snippet.ts", content: pastedCode }]
              : []),
          ];
          payload = { ...payload, virtualFiles: files };
        }
      } else {
        payload = { ...payload, query };
      }
    }

    try {
      const response = await fetch("/api/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!response.ok || !response.body) {
        const text = await response.text();
        throw new Error(text || `Request failed (${response.status})`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split("\n\n");
        buffer = parts.pop() || "";

        for (const chunk of parts) {
          const line = chunk
            .split("\n")
            .find((l) => l.startsWith("data: "));
          if (!line) continue;
          const event = JSON.parse(line.slice(6)) as StreamProgressEvent;
          if (event.type === "status") {
            setLogs((prev) => [...prev, `[${event.step.toUpperCase()}] ${event.detail}`]);
          } else if (event.type === "streaming_url") {
            setStreamingUrl(event.url);
            setLogs((prev) => [...prev, `[TINYFISH BROWSER] Live browser session ready`]);
          } else if (event.type === "agent_progress") {
            setLogs((prev) => [...prev, `[AGENT] ${event.purpose}`]);
          } else if (event.type === "report") {
            setReport(event.report);
            setLogs((prev) => [...prev, `[COMPLETE] Threat report synthesized.`]);
          } else if (event.type === "error") {
            setErrorMsg(event.message);
          }
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setRunning(false);
    }
  }

  const filteredFindings =
    report?.findings.filter(
      (f) => severityFilter === "ALL" || f.severity === severityFilter
    ) ?? [];

  return (
    <div className="min-h-screen bg-white text-neutral-950 px-4 py-8 sm:px-8 max-w-6xl mx-auto">
      {/* Header */}
      <header className="flex flex-col gap-4 border-b border-neutral-200 pb-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-black text-white font-mono text-sm font-bold">
              SF
            </span>
            <h1 className="text-2xl font-semibold tracking-tight text-black">
              SentinelFish
            </h1>
            <span className="rounded-full border border-neutral-300 bg-neutral-100 px-2.5 py-0.5 text-xs font-medium text-neutral-800">
              TinyFish + Workspace Security
            </span>
          </div>
          <p className="mt-1.5 text-sm text-neutral-600">
            Audits AI-assisted codebases, CVEs, suspicious domains, and emerging threats using live web intelligence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span
            className={`rounded-full border px-2.5 py-1 font-medium ${
              engines.tinyfish
                ? "border-black bg-black text-white"
                : "border-neutral-300 bg-neutral-100 text-neutral-700"
            }`}
          >
            TinyFish: {engines.tinyfish ? "Connected" : "Missing Key"}
          </span>
          <span
            className={`rounded-full border px-2.5 py-1 font-medium ${
              engines.gemini
                ? "border-neutral-800 bg-white text-neutral-900"
                : "border-neutral-300 bg-neutral-100 text-neutral-700"
            }`}
          >
            Gemini 4: {engines.gemini ? "Ready" : "Fallback"}
          </span>
          <code className="rounded-md border border-neutral-200 bg-neutral-100 px-2.5 py-1 text-neutral-800 font-mono">
            CLI: npm run scan
          </code>
        </div>
      </header>

      {/* Investigation Launcher */}
      <section className="mt-6 rounded-2xl border border-neutral-200 bg-neutral-50 p-5 shadow-xs">
        <div className="flex flex-wrap gap-2 border-b border-neutral-200 pb-4">
          {(
            [
              ["workspace", "Workspace Audit"],
              ["cve", "CVE / Vulnerability"],
              ["domain", "Suspicious Domain"],
              ["threat", "Emerging Threat"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setMode(key)}
              className={`rounded-lg px-3.5 py-1.5 text-sm font-medium transition ${
                mode === key
                  ? "bg-black text-white"
                  : "border border-neutral-300 bg-white text-neutral-700 hover:bg-neutral-100"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "workspace" ? (
          <div className="mt-4 space-y-4">
            <div className="flex flex-wrap gap-2">
              {(
                [
                  ["local", "Local Folder"],
                  ["demo", "Demo Vulnerable AI-App"],
                  ["github", "GitHub Repo URL"],
                  ["paste", "Upload / Paste Code"],
                ] as const
              ).map(([src, label]) => (
                <button
                  key={src}
                  type="button"
                  onClick={() => setWorkspaceSource(src)}
                  className={`rounded-md border px-3 py-1 text-xs font-medium transition ${
                    workspaceSource === src
                      ? "border-black bg-black text-white"
                      : "border-neutral-300 bg-white text-neutral-700 hover:bg-neutral-100"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {workspaceSource === "local" && (
              <div>
                <label className="block text-xs font-medium text-neutral-700 mb-1.5">
                  Local Workspace Directory Path
                </label>
                <input
                  type="text"
                  value={workspacePath}
                  onChange={(e) => setWorkspacePath(e.target.value)}
                  placeholder="/path/to/your/project"
                  className="w-full rounded-xl border border-neutral-300 bg-white px-3.5 py-2.5 text-sm text-black font-mono focus:border-black focus:outline-none"
                />
              </div>
            )}

            {workspaceSource === "demo" && (
              <div className="rounded-xl border border-neutral-300 bg-white p-3.5 text-xs text-neutral-700">
                Scans a realistic 3-file AI-generated app (<code className="font-mono text-black">package.json</code>,{" "}
                <code className="font-mono text-black">app/api/preview/route.ts</code>,{" "}
                <code className="font-mono text-black">components/RichNote.tsx</code>) with SSRF, command injection, XSS, outdated packages, and an outbound webhook domain — then correlates live CVEs via TinyFish.
              </div>
            )}

            {workspaceSource === "github" && (
              <div>
                <label className="block text-xs font-medium text-neutral-700 mb-1.5">
                  Public GitHub Repository URL
                </label>
                <input
                  type="url"
                  value={githubUrl}
                  onChange={(e) => setGithubUrl(e.target.value)}
                  placeholder="https://github.com/vercel/next.js"
                  className="w-full rounded-xl border border-neutral-300 bg-white px-3.5 py-2.5 text-sm text-black font-mono focus:border-black focus:outline-none"
                />
              </div>
            )}

            {workspaceSource === "paste" && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-3">
                  <input
                    type="file"
                    multiple
                    onChange={handleFileUpload}
                    className="text-xs text-neutral-700 file:mr-3 file:rounded-lg file:border file:border-neutral-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-black hover:file:bg-neutral-100"
                  />
                  {uploadedFiles.length > 0 && (
                    <span className="text-xs font-medium text-black">
                      {uploadedFiles.length} file(s) ready
                    </span>
                  )}
                </div>
                <input
                  type="text"
                  value={pastedPath}
                  onChange={(e) => setPastedPath(e.target.value)}
                  placeholder="Filename (e.g. app/api/route.ts)"
                  className="w-full rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs text-black font-mono focus:border-black focus:outline-none"
                />
                <textarea
                  rows={5}
                  value={pastedCode}
                  onChange={(e) => setPastedCode(e.target.value)}
                  placeholder="Paste code or package.json here..."
                  className="w-full rounded-xl border border-neutral-300 bg-white p-3 text-xs text-black font-mono focus:border-black focus:outline-none"
                />
              </div>
            )}
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            <label className="block text-xs font-medium text-neutral-700">
              {mode === "cve"
                ? "CVE ID or Package Vulnerability"
                : mode === "domain"
                  ? "Suspicious Domain or URL"
                  : "Emerging Threat or Campaign"}
            </label>
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={
                mode === "cve"
                  ? "e.g. CVE-2024-3094 or Next.js middleware bypass"
                  : mode === "domain"
                    ? "e.g. https://example-login-verify.com"
                    : "e.g. npm supply chain attack 2026"
              }
              className="w-full rounded-xl border border-neutral-300 bg-white px-3.5 py-2.5 text-sm text-black focus:border-black focus:outline-none"
            />
            <div className="flex flex-wrap gap-2 text-xs">
              {(mode === "cve"
                ? ["CVE-2024-3094", "CVE-2025-29927", "CVE-2021-44228"]
                : mode === "domain"
                  ? ["hacker-news.firebaseio.com", "auth-login-verify.example"]
                  : ["CISA KEV recent vulnerabilities", "npm AI slopsquatting packages"]
              ).map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setQuery(preset)}
                  className="rounded-md border border-neutral-300 bg-white px-2.5 py-1 text-neutral-700 hover:border-black hover:text-black"
                >
                  Try: {preset}
                </button>
              ))}
            </div>
          </div>
        )}

        <div className="mt-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-t border-neutral-200 pt-4">
          <label className="inline-flex items-center gap-2 text-xs text-neutral-700 cursor-pointer">
            <input
              type="checkbox"
              checked={enableDeepBrowser}
              onChange={(e) => setEnableDeepBrowser(e.target.checked)}
              className="rounded border-neutral-400 accent-black"
            />
            Enable live TinyFish Browser Agent (<code className="font-mono text-black">agent.stream</code>)
          </label>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={running}
              onClick={() => {
                setMode("workspace");
                setWorkspaceSource("demo");
                void startInvestigation({
                  mode: "workspace",
                  virtualFiles: DEMO_VULNERABLE_FILES,
                  enableDeepBrowser,
                });
              }}
              className="rounded-xl border border-neutral-300 bg-white px-3.5 py-2 text-xs font-medium text-neutral-900 hover:bg-neutral-100 disabled:opacity-50"
            >
              Quick Demo Scan
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => void startInvestigation()}
              className="rounded-xl bg-black px-5 py-2 text-sm font-semibold text-white hover:bg-neutral-800 disabled:opacity-50"
            >
              {running ? "Investigating..." : "Run Investigation"}
            </button>
          </div>
        </div>
      </section>

      {/* Live Progress Feed */}
      {(logs.length > 0 || errorMsg) && (
        <section className="mt-5 rounded-2xl border border-neutral-200 bg-neutral-50 p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-neutral-600">
              Live Investigation Telemetry
            </h2>
            {streamingUrl && (
              <a
                href={streamingUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="rounded-md border border-black bg-black px-2.5 py-1 text-xs font-medium text-white hover:bg-neutral-800"
              >
                Open Live TinyFish Browser View ↗
              </a>
            )}
          </div>
          <div className="mt-2.5 max-h-36 overflow-y-auto space-y-1 font-mono text-xs text-neutral-800">
            {logs.map((line, i) => (
              <div key={i} className="truncate">
                {line}
              </div>
            ))}
          </div>
          {errorMsg && (
            <div className="mt-3 rounded-lg border border-black bg-white p-3 text-xs font-medium text-black">
              {errorMsg}
            </div>
          )}
        </section>
      )}

      {/* Report Output */}
      {report && (
        <main className="mt-6 space-y-6">
          {/* Summary Banner */}
          <section className="rounded-2xl border border-neutral-200 bg-white p-6">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-2 max-w-3xl">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-md border px-2.5 py-0.5 text-xs font-bold ${
                      SEVERITY_BADGE[report.riskLevel]
                    }`}
                  >
                    {report.riskLevel} RISK
                  </span>
                  <span className="text-xs text-neutral-600 font-mono">
                    {report.targetSummary}
                  </span>
                </div>
                <p className="text-sm leading-relaxed text-neutral-800">
                  {report.executiveSummary}
                </p>
                {report.engines.geminiNote && (
                  <p className="text-xs text-neutral-600">{report.engines.geminiNote}</p>
                )}
              </div>

              <div className="flex flex-col items-start sm:items-end gap-2 shrink-0">
                <div className="rounded-xl border border-neutral-300 bg-neutral-50 px-4 py-2 text-center">
                  <div className="text-[11px] uppercase text-neutral-500">Risk Score</div>
                  <div className="text-3xl font-bold text-black font-mono">
                    {report.overallRiskScore}
                    <span className="text-sm text-neutral-500">/100</span>
                  </div>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      downloadFile(
                        "sentinelfish-report.md",
                        reportToMarkdown(report),
                        "text/markdown"
                      )
                    }
                    className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-900 hover:bg-neutral-100"
                  >
                    Export Markdown
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadFile(
                        "sentinelfish-report.json",
                        JSON.stringify(report, null, 2),
                        "application/json"
                      )
                    }
                    className="rounded-lg border border-neutral-300 bg-white px-3 py-1.5 text-xs font-medium text-neutral-900 hover:bg-neutral-100"
                  >
                    Export JSON
                  </button>
                </div>
              </div>
            </div>

            {report.scanStats && (
              <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4 border-t border-neutral-200 pt-4">
                {[
                  ["Files Scanned", report.scanStats.filesScanned],
                  ["Dependencies", report.scanStats.dependenciesFound],
                  ["External Domains", report.scanStats.domainsExtracted],
                  ["Code Sinks", report.scanStats.codeSinksFound],
                ].map(([label, val]) => (
                  <div
                    key={String(label)}
                    className="rounded-xl border border-neutral-200 bg-neutral-50 p-3"
                  >
                    <div className="text-xs text-neutral-600">{label}</div>
                    <div className="mt-1 text-xl font-semibold text-black font-mono">
                      {val}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Master AI Fix Prompt for Non-Coders (Workspace audits only) */}
          {report.masterFixPrompt && (
            <section className="rounded-2xl border-2 border-black bg-neutral-50 p-5 space-y-3">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h2 className="text-base font-semibold text-black">
                    Fix All Issues with Your AI Assistant (No Coding Needed)
                  </h2>
                  <p className="mt-0.5 text-xs text-neutral-600">
                    Copy this ready-to-use prompt and paste it into Cursor, Claude, ChatGPT, Codex, or Antigravity to fix everything safely.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void copyPrompt("master", report.masterFixPrompt ?? "")}
                  className="shrink-0 rounded-xl bg-black px-4 py-2 text-xs font-semibold text-white hover:bg-neutral-800"
                >
                  {copiedKey === "master" ? "Copied Master Prompt!" : "Copy Master AI Fix Prompt"}
                </button>
              </div>
              <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap rounded-xl border border-neutral-300 bg-white p-3.5 text-xs text-neutral-900 font-mono leading-relaxed">
                {report.masterFixPrompt}
              </pre>
            </section>
          )}

          {/* Findings */}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-lg font-semibold text-black">
                Correlated Findings ({filteredFindings.length})
              </h2>
              <div className="flex flex-wrap gap-1.5 text-xs">
                {(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const).map(
                  (sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`rounded-md px-2.5 py-1 font-medium ${
                        severityFilter === sev
                          ? "bg-black text-white"
                          : "bg-white text-neutral-700 border border-neutral-300 hover:bg-neutral-100"
                      }`}
                    >
                      {sev}
                    </button>
                  )
                )}
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-xl border border-neutral-200 bg-neutral-50 p-6 text-sm text-neutral-600">
                No findings match the current filter.
              </div>
            ) : (
              filteredFindings.map((finding) => (
                <article
                  key={finding.id}
                  className="rounded-2xl border border-neutral-200 bg-white p-5 space-y-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-bold ${
                            SEVERITY_BADGE[finding.severity]
                          }`}
                        >
                          {finding.severity}
                        </span>
                        <span className="rounded border border-neutral-300 bg-neutral-100 px-2 py-0.5 text-xs text-neutral-800">
                          {finding.category}
                        </span>
                        <span className="text-xs text-neutral-600">
                          Confidence: {finding.confidence}
                        </span>
                      </div>
                      <h3 className="mt-2 text-base font-semibold text-black">
                        {finding.title}
                      </h3>
                      <code className="mt-1 inline-block text-xs text-neutral-700 font-mono">
                        {finding.target}
                      </code>
                    </div>
                    {finding.actionableFix.aiFixPrompt && (
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedPromptId((curr) =>
                              curr === finding.id ? null : finding.id
                            )
                          }
                          className="rounded-lg border border-neutral-300 bg-white px-2.5 py-1.5 text-xs text-neutral-800 hover:bg-neutral-100"
                        >
                          {expandedPromptId === finding.id ? "Hide Prompt" : "View AI Prompt"}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void copyPrompt(finding.id, finding.actionableFix.aiFixPrompt ?? "")
                          }
                          className="rounded-lg bg-black px-3 py-1.5 text-xs font-medium text-white hover:bg-neutral-800"
                        >
                          {copiedKey === finding.id ? "Copied!" : "Copy AI Fix Prompt"}
                        </button>
                      </div>
                    )}
                  </div>

                  {expandedPromptId === finding.id && finding.actionableFix.aiFixPrompt && (
                    <pre className="overflow-x-auto whitespace-pre-wrap rounded-xl border border-neutral-300 bg-neutral-50 p-3 text-xs text-neutral-900 font-mono">
                      {finding.actionableFix.aiFixPrompt}
                    </pre>
                  )}

                  <p className="text-sm text-neutral-700 leading-relaxed">
                    {finding.riskAssessment}
                  </p>

                  <div className="grid gap-3 sm:grid-cols-3 text-xs">
                    <div className="rounded-xl border border-neutral-200 bg-neutral-50 p-3">
                      <div className="font-semibold text-black">Immediate (0-1h)</div>
                      <p className="mt-1 text-neutral-700">{finding.actionableFix.immediate}</p>
                    </div>
                    <div className="rounded-xl border border-neutral-200 bg-neutral-50 p-3">
                      <div className="font-semibold text-black">Remediation</div>
                      <p className="mt-1 text-neutral-700">{finding.actionableFix.remediation}</p>
                    </div>
                    <div className="rounded-xl border border-neutral-200 bg-neutral-50 p-3">
                      <div className="font-semibold text-black">Verify</div>
                      <p className="mt-1 text-neutral-700">{finding.actionableFix.verify}</p>
                    </div>
                  </div>

                  {finding.actionableFix.codePatch && (
                    <pre className="overflow-x-auto rounded-xl border border-neutral-200 bg-neutral-100 p-3 text-xs text-neutral-900 font-mono">
                      {finding.actionableFix.codePatch}
                    </pre>
                  )}

                  {finding.evidence.length > 0 && (
                    <div className="space-y-1.5 border-t border-neutral-200 pt-3">
                      <div className="text-xs font-semibold text-neutral-600">
                        Backing Evidence ({finding.evidence.length})
                      </div>
                      {finding.evidence.map((ev, i) => (
                        <div
                          key={i}
                          className="flex flex-col gap-0.5 rounded-lg border border-neutral-200 bg-neutral-50 px-3 py-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded border border-neutral-300 bg-white px-1.5 py-0.5 text-[10px] font-medium text-neutral-800">
                              {ev.verification}
                            </span>
                            <a
                              href={ev.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="font-medium text-black hover:underline underline"
                            >
                              {ev.title}
                            </a>
                          </div>
                          <p className="text-neutral-600 line-clamp-2">{ev.snippet}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </article>
              ))
            )}
          </section>

          {/* Playbook & Sources */}
          <section className="grid gap-6 lg:grid-cols-2">
            <div className="rounded-2xl border border-neutral-200 bg-white p-5 space-y-4">
              <h2 className="text-base font-semibold text-black">
                Actionable Defensive Playbook
              </h2>
              <div className="space-y-3 text-xs">
                <div>
                  <h3 className="font-semibold text-black">Immediate Containment (0-1h)</h3>
                  <ul className="mt-1 list-disc pl-4 space-y-1 text-neutral-700">
                    {report.playbook.immediateContainment.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="font-semibold text-black">Remediation</h3>
                  <ul className="mt-1 list-disc pl-4 space-y-1 text-neutral-700">
                    {report.playbook.remediationSteps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="font-semibold text-black">Verification</h3>
                  <ul className="mt-1 list-disc pl-4 space-y-1 text-neutral-700">
                    {report.playbook.verificationChecks.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            <div className="rounded-2xl border border-neutral-200 bg-white p-5 space-y-3">
              <h2 className="text-base font-semibold text-black">
                Live Intelligence Sources ({report.sources.length})
              </h2>
              <div className="max-h-72 overflow-y-auto space-y-2 pr-1">
                {report.sources.map((src, i) => (
                  <a
                    key={i}
                    href={src.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="block rounded-xl border border-neutral-200 bg-neutral-50 p-3 hover:border-black"
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium text-black truncate">{src.title}</span>
                      <span className="shrink-0 rounded border border-neutral-300 bg-white px-1.5 py-0.5 text-[10px] text-neutral-800">
                        {src.verification}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-[11px] text-neutral-500 font-mono">
                      {src.url}
                    </div>
                    <p className="mt-1 text-xs text-neutral-600 line-clamp-2">{src.snippet}</p>
                  </a>
                ))}
              </div>
            </div>
          </section>
        </main>
      )}
    </div>
  );
}

