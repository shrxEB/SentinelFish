import fs from "node:fs/promises";
import path from "node:path";
import type {
  CodeFinding,
  DependencyInfo,
  DiscoveredDomain,
  Severity,
  VirtualFileInput,
  WorkspaceScanResult,
} from "./types";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".next",
  ".git",
  "dist",
  "build",
  "coverage",
  ".turbo",
  ".vercel",
  "__pycache__",
  ".venv",
  "venv",
]);

const CODE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rb",
  ".php",
  ".java",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".txt",
]);

const MAX_FILES = 180;
const MAX_FILE_BYTES = 160_000;

interface RuleDef {
  id: string;
  title: string;
  severity: Severity;
  category: CodeFinding["category"];
  pattern: RegExp;
  explanation: string;
  searchQueryHint: string;
  skipFilePattern?: RegExp;
  redactMatch?: boolean;
}

const CODE_RULES: RuleDef[] = [
  {
    id: "hardcoded-secret",
    title: "Hardcoded API key or private credential",
    severity: "CRITICAL",
    category: "secrets",
    pattern:
      /(?:sk-[a-zA-Z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
    explanation:
      "Credentials committed into source or config files can be harvested by automated scanners or leaked via client bundles.",
    searchQueryHint: "hardcoded API key credential leakage remediation OWASP",
    skipFilePattern: /\.env(\.|$)/,
    redactMatch: true,
  },
  {
    id: "command-exec",
    title: "Dynamic shell/command execution sink",
    severity: "HIGH",
    category: "command-injection",
    pattern:
      /(?:child_process.*(?:exec|execSync)\s*\(|(?:^|\W)(?:execSync|exec)\s*\(\s*`[^`]*\$\{|subprocess\.(?:run|Popen)\s*\([^)]*shell\s*=\s*True|os\.system\s*\()/,
    explanation:
      "Interpolating variables into shell commands enables arbitrary OS command injection if any input is user-influenced.",
    searchQueryHint: "Node.js child_process exec command injection CVE advisory",
  },
  {
    id: "eval-sink",
    title: "Dynamic code evaluation (eval / new Function)",
    severity: "HIGH",
    category: "code-execution",
    pattern: /(?:^|\W)(?:eval\s*\(|new\s+Function\s*\(|vm\.runInNewContext\s*\()/,
    explanation:
      "Dynamic code execution turns untrusted strings into arbitrary server or client code execution.",
    searchQueryHint: "JavaScript eval new Function RCE vulnerability advisory",
  },
  {
    id: "xss-sink",
    title: "Unsafe raw HTML injection sink",
    severity: "MEDIUM",
    category: "xss",
    pattern: /(?:dangerouslySetInnerHTML\s*=|\.innerHTML\s*=|document\.write\s*\()/,
    explanation:
      "Writing unsanitized HTML directly into the DOM exposes users to stored or reflected Cross-Site Scripting (XSS).",
    searchQueryHint: "React dangerouslySetInnerHTML DOM XSS mitigation advisory",
  },
  {
    id: "sql-interpolation",
    title: "Template-interpolated SQL query",
    severity: "CRITICAL",
    category: "sql-injection",
    pattern:
      /(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`"']*\$\{[^}]+\}/i,
    explanation:
      "String-interpolated SQL queries allow attackers to break query syntax and exfiltrate or modify database records.",
    searchQueryHint: "SQL injection parameterized queries CVE prevention",
  },
  {
    id: "ssrf-fetch",
    title: "Potential SSRF via dynamic request URL",
    severity: "HIGH",
    category: "ssrf",
    pattern:
      /(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.|request\.|body\.|params\.|searchParams\.|url\b|`https?:\/\/\$\{)/,
    explanation:
      "Fetching user-supplied URLs without an allowlist can expose internal metadata endpoints (e.g., 169.254.169.254) or private services.",
    searchQueryHint: "Server-Side Request Forgery SSRF fetch mitigation advisory",
  },
  {
    id: "tls-disabled",
    title: "TLS certificate verification disabled",
    severity: "HIGH",
    category: "insecure-config",
    pattern:
      /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/,
    explanation:
      "Disabling TLS verification allows Man-in-the-Middle (MitM) attackers to intercept or tamper with upstream traffic.",
    searchQueryHint: "NODE_TLS_REJECT_UNAUTHORIZED rejectUnauthorized false MitM risk",
  },
  {
    id: "weak-crypto",
    title: "Weak hash algorithm (MD5 / SHA-1)",
    severity: "LOW",
    category: "weak-crypto",
    pattern: /createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\(/,
    explanation:
      "MD5 and SHA-1 are collision-vulnerable and unsafe for signatures, integrity checks, or password derivation.",
    searchQueryHint: "MD5 SHA1 collision vulnerability NIST deprecation",
  },
];

const URL_REGEX = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[/:?#][^\s"'`<>)\]]*)?/g;

const NOISY_DOMAINS = new Set([
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "w3.org",
  "www.w3.org",
  "schema.org",
  "json-schema.org",
  "nextjs.org",
  "vercel.com",
  "react.dev",
  "reactjs.org",
  "developer.mozilla.org",
  "github.com",
  "npmjs.com",
  "registry.npmjs.org",
  "fonts.googleapis.com",
  "fonts.gstatic.com",
  "example.com",
]);

function redactSecret(lineText: string): string {
  return lineText.replace(
    /(sk-[a-zA-Z0-9_-]{6})[a-zA-Z0-9_-]+|(AIza[0-9A-Za-z_-]{4})[0-9A-Za-z_-]+|(ghp_[0-9A-Za-z]{4})[0-9A-Za-z]+|(AKIA[0-9A-Z]{4})[0-9A-Z]+/g,
    (_, a, b, c, d) => `${a || b || c || d}***REDACTED***`
  );
}

function parsePackageJson(filePath: string, content: string): DependencyInfo[] {
  try {
    const parsed = JSON.parse(content) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const deps: DependencyInfo[] = [];
    for (const [name, version] of Object.entries(parsed.dependencies ?? {})) {
      deps.push({ name, version, ecosystem: "npm", sourceFile: filePath, isDev: false });
    }
    for (const [name, version] of Object.entries(parsed.devDependencies ?? {})) {
      deps.push({ name, version, ecosystem: "npm", sourceFile: filePath, isDev: true });
    }
    return deps;
  } catch {
    return [];
  }
}

function parseRequirementsTxt(filePath: string, content: string): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=)?\s*([^\s;#]+)?/);
    if (match) {
      deps.push({
        name: match[1],
        version: match[2] || "*",
        ecosystem: "pypi",
        sourceFile: filePath,
      });
    }
  }
  return deps;
}

function scanSingleFile(
  relPath: string,
  content: string,
  out: {
    dependencies: DependencyInfo[];
    domains: DiscoveredDomain[];
    codeFindings: CodeFinding[];
  }
) {
  const baseName = path.basename(relPath);
  if (baseName === "package.json") {
    out.dependencies.push(...parsePackageJson(relPath, content));
  } else if (baseName === "requirements.txt") {
    out.dependencies.push(...parseRequirementsTxt(relPath, content));
  }

  // Skip scanning the scanner's own rule definitions to avoid self-referential false positives
  if (relPath.endsWith("workspace-scanner.ts")) {
    return;
  }

  const lines = content.split(/\r?\n/);
  const seenDomains = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    const lineNo = i + 1;

    for (const rule of CODE_RULES) {
      if (rule.skipFilePattern && rule.skipFilePattern.test(baseName)) {
        continue;
      }
      if (rule.pattern.test(lineText)) {
        const snippet = (rule.redactMatch ? redactSecret(lineText) : lineText).trim().slice(0, 180);
        out.codeFindings.push({
          id: `${rule.id}-${relPath}-${lineNo}`,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          file: relPath,
          line: lineNo,
          snippet,
          explanation: rule.explanation,
          searchQueryHint: rule.searchQueryHint,
        });
      }
    }

    URL_REGEX.lastIndex = 0;
    let urlMatch: RegExpExecArray | null;
    while ((urlMatch = URL_REGEX.exec(lineText)) !== null) {
      const fullUrl = urlMatch[0];
      const domain = urlMatch[1].toLowerCase();
      if (NOISY_DOMAINS.has(domain)) continue;
      const key = `${domain}@${relPath}`;
      if (seenDomains.has(key)) continue;
      seenDomains.add(key);
      out.domains.push({
        domain,
        url: fullUrl.slice(0, 200),
        file: relPath,
        line: lineNo,
        snippet: redactSecret(lineText).trim().slice(0, 160),
      });
    }
  }
}

async function collectFiles(dir: string, root: string, files: string[]) {
  if (files.length >= MAX_FILES) return;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (files.length >= MAX_FILES) break;
    if (IGNORED_DIRS.has(entry.name)) continue;

    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await collectFiles(fullPath, root, files);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (
        CODE_EXTENSIONS.has(ext) ||
        entry.name === "package.json" ||
        entry.name === "requirements.txt" ||
        entry.name === "Dockerfile"
      ) {
        if (entry.name === "package-lock.json" || entry.name === "yarn.lock" || entry.name === "pnpm-lock.yaml") {
          continue;
        }
        files.push(fullPath);
      }
    }
  }
}

/**
 * Scans a local workspace directory on disk for dependencies, outbound domains,
 * and common security anti-patterns.
 */
export async function scanWorkspaceDirectory(workspacePath: string): Promise<WorkspaceScanResult> {
  const resolved = path.resolve(workspacePath);
  const stat = await fs.stat(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Workspace path is not a directory: ${resolved}`);
  }

  const filePaths: string[] = [];
  await collectFiles(resolved, resolved, filePaths);

  const dependencies: DependencyInfo[] = [];
  const domains: DiscoveredDomain[] = [];
  const codeFindings: CodeFinding[] = [];
  let totalFilesScanned = 0;

  for (const fullPath of filePaths) {
    try {
      const fileStat = await fs.stat(fullPath);
      if (fileStat.size > MAX_FILE_BYTES) continue;
      const content = await fs.readFile(fullPath, "utf8");
      const relPath = path.relative(resolved, fullPath) || path.basename(fullPath);
      totalFilesScanned++;
      scanSingleFile(relPath, content, { dependencies, domains, codeFindings });
    } catch {
      // Skip unreadable files
    }
  }

  return {
    rootPath: resolved,
    totalFilesScanned,
    dependencies,
    domains: domains.slice(0, 30),
    codeFindings: codeFindings.slice(0, 50),
  };
}

/**
 * Scans an in-memory set of uploaded/pasted workspace files.
 */
export function scanVirtualFiles(
  label: string,
  files: VirtualFileInput[]
): WorkspaceScanResult {
  const dependencies: DependencyInfo[] = [];
  const domains: DiscoveredDomain[] = [];
  const codeFindings: CodeFinding[] = [];

  for (const file of files.slice(0, MAX_FILES)) {
    scanSingleFile(file.path, file.content.slice(0, MAX_FILE_BYTES), {
      dependencies,
      domains,
      codeFindings,
    });
  }

  return {
    rootPath: label,
    totalFilesScanned: Math.min(files.length, MAX_FILES),
    dependencies,
    domains: domains.slice(0, 30),
    codeFindings: codeFindings.slice(0, 50),
  };
}

