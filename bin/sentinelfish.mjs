#!/usr/bin/env node
/**
 * SentinelFish Workspace CLI — scans a local codebase for security sinks,
 * dependencies, and outbound domains, then correlates live advisories via TinyFish.
 *
 * Usage:
 *   npm run scan
 *   node --env-file=.env.local bin/sentinelfish.mjs /path/to/workspace
 */

import fs from "node:fs/promises";
import path from "node:path";
import { TinyFish } from "@tiny-fish/sdk";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".next",
  ".git",
  "dist",
  "build",
  "coverage",
  ".turbo",
]);

const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".json", ".yml", ".yaml"]);

const RULES = [
  {
    id: "hardcoded-secret",
    severity: "CRITICAL",
    title: "Hardcoded API key or private credential",
    pattern: /(?:sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})/,
  },
  {
    id: "command-exec",
    severity: "HIGH",
    title: "Dynamic shell/command execution sink",
    pattern: /(?:execSync|exec)\s*\(\s*`[^`]*\$\{|subprocess\.(?:run|Popen)\s*\([^)]*shell\s*=\s*True/,
  },
  {
    id: "eval-sink",
    severity: "HIGH",
    title: "Dynamic code execution (eval / new Function)",
    pattern: /(?:^|\W)(?:eval\s*\(|new\s+Function\s*\()/,
  },
  {
    id: "xss-sink",
    severity: "MEDIUM",
    title: "Unsafe raw HTML injection sink",
    pattern: /(?:dangerouslySetInnerHTML\s*=|\.innerHTML\s*=)/,
  },
  {
    id: "ssrf-fetch",
    severity: "HIGH",
    title: "Potential SSRF via dynamic request URL",
    pattern: /(?:fetch|axios\.(?:get|post))\s*\(\s*(?:req\.|request\.|body\.|url\b|`https?:\/\/\$\{)/,
  },
];

const URL_REGEX = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[/:?#][^\s"'`<>)\]]*)?/g;
const NOISY = new Set(["localhost", "127.0.0.1", "w3.org", "github.com", "nextjs.org", "vercel.com"]);

async function walk(dir, files = []) {
  if (files.length >= 150) return files;
  const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const entry of entries) {
    if (files.length >= 150) break;
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await walk(full, files);
    } else if (entry.isFile()) {
      if (entry.name === "package-lock.json") continue;
      if (CODE_EXTS.has(path.extname(entry.name)) || entry.name === "package.json") {
        files.push(full);
      }
    }
  }
  return files;
}

async function main() {
  const targetDir = path.resolve(process.argv[2] || process.cwd());
  console.log(`\n[SentinelFish] Scanning workspace: ${targetDir}`);

  const files = await walk(targetDir);
  const deps = [];
  const domains = new Set();
  const sinks = [];

  for (const filePath of files) {
    const rel = path.relative(targetDir, filePath);
    if (rel.endsWith("sentinelfish.mjs") || rel.endsWith("workspace-scanner.ts")) continue;
    const content = await fs.readFile(filePath, "utf8").catch(() => "");
    if (!content) continue;

    if (path.basename(filePath) === "package.json") {
      try {
        const pkg = JSON.parse(content);
        for (const [name, version] of Object.entries(pkg.dependencies || {})) {
          deps.push({ name, version });
        }
      } catch {
        // ignore invalid package.json
      }
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of RULES) {
        if (rule.pattern.test(line)) {
          sinks.push({ severity: rule.severity, title: rule.title, location: `${rel}:${i + 1}` });
        }
      }
      URL_REGEX.lastIndex = 0;
      let m;
      while ((m = URL_REGEX.exec(line)) !== null) {
        const d = m[1].toLowerCase();
        if (!NOISY.has(d)) domains.add(d);
      }
    }
  }

  console.log(
    `[SentinelFish] Scanned ${files.length} files | ${deps.length} deps | ${domains.size} external domains | ${sinks.length} code sinks`
  );

  const apiKey = process.env.TINYFISH_API_KEY?.trim();
  const advisories = [];

  if (apiKey) {
    const tf = new TinyFish({ apiKey });
    const queries = [
      ...deps.slice(0, 3).map((d) => `${d.name} ${d.version} CVE security advisory`),
      ...Array.from(domains).slice(0, 2).map((d) => `${d} security threat reputation`),
    ];
    console.log(`[SentinelFish] Querying TinyFish live intel (${queries.length} searches)...`);
    const settled = await Promise.allSettled(
      queries.map((query) => tf.search.query({ query }))
    );
    for (const item of settled) {
      if (item.status === "fulfilled") {
        for (const r of item.value.results.slice(0, 2)) {
          advisories.push(r);
        }
      }
    }
  } else {
    console.log("[SentinelFish] TINYFISH_API_KEY not set — skipping live TinyFish lookup.");
  }

  const aiFixLines = sinks.length
    ? sinks.map(
        (s, i) =>
          `${i + 1}. [${s.severity}] Fix "${s.title}" at ${s.location} safely without breaking existing app behavior.`
      )
    : ["1. Review dependencies and external domains below and verify all are intentional and up to date."];

  const lines = [
    `# SentinelFish Workspace Threat Report`,
    `- **Workspace:** \`${targetDir}\``,
    `- **Files scanned:** ${files.length}`,
    `- **Code sinks found:** ${sinks.length}`,
    `- **External domains:** ${Array.from(domains).join(", ") || "None"}`,
    `- **Live TinyFish advisories:** ${advisories.length}`,
    "",
    "## Code Findings",
    ...(sinks.length > 0
      ? sinks.map((s) => `- **[${s.severity}]** ${s.title} (\`${s.location}\`)`)
      : ["- No high-risk code sinks detected."]),
    "",
    "## Live TinyFish Intelligence Sources",
    ...(advisories.length > 0
      ? advisories.map((a) => `- [${a.title}](${a.url}) — ${a.snippet.slice(0, 140)}`)
      : ["- No live advisories collected."]),
    "",
    "## AI Fix Prompt (Paste into Cursor / Claude / ChatGPT / Antigravity)",
    "```text",
    `Please review and fix these security findings in ${targetDir}:`,
    ...aiFixLines,
    "Keep secrets in .env.local, preserve existing features, run lint/type-check, and explain changes in plain English.",
    "```",
    "",
  ];

  const outFile = path.join(targetDir, "sentinelfish-report.md");
  await fs.writeFile(outFile, lines.join("\n"), "utf8");
  console.log(`[SentinelFish] Wrote report to ${outFile}\n`);
}

main().catch((err) => {
  console.error("[SentinelFish] Error:", err.message);
  process.exit(1);
});

