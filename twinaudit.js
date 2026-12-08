#!/usr/bin/env node
/**
 * twinaudit — one local, offline, read-only scan for the two surfaces
 * an AI-built project exposes:
 *
 *   1. The app itself (Next.js/Supabase/Firebase style stacks):
 *      hardcoded secrets, service_role exposure, RLS mistakes,
 *      Firebase rules, public-prefix env secrets, CORS, dangerous
 *      patterns, secrets in logs, unauthenticated API routes.
 *   2. The agent around it: MCP server configuration, agent
 *      permission settings, agent hooks, and SKILL.md / instruction
 *      files.
 *
 * No dependencies (Node.js stdlib only). Nothing is executed, nothing
 * is uploaded, no account, no telemetry. Findings never contain
 * secret values.
 *
 * Usage:
 *   twinaudit <project-dir> [--json] [--format md] [--out FILE]
 *   twinaudit --help | --version
 *
 * Exit code: 0 = no High/Critical findings; 1 = at least one
 * High/Critical finding; 2 = usage / I/O error.
 *
 * Suppression: a `.twinaudit-ignore` file in the scanned root with
 * one entry per line — `RULE-ID`, `path/to/file`, or
 * `path/to/file:RULE-ID` — or an inline `twinaudit-ignore` comment
 * on the flagged line.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const agent = require('./checks-agent');
const deploy = require('./checks-deploy');

const VERSION = '0.1.0';

function finding(id, severity, file, line, rule, message, recommendation) {
  return { id, severity, file, line, rule, message, recommendation };
}

// ---------------------------------------------------------------------------
// SEC-01 — hardcoded secrets
// ---------------------------------------------------------------------------

// [label, regex, severity]. Regexes match the value shape; the matched
// value itself is never copied into a finding.
const SECRET_PATTERNS = [
  ['Stripe live secret key (sk_live_...)', /\bsk_live_[A-Za-z0-9]{16,}\b/, 'High'],
  ['Stripe restricted live key (rk_live_...)', /\brk_live_[A-Za-z0-9]{16,}\b/, 'High'],
  ['OpenAI/Anthropic-style API key (sk-...)',
    /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}\b/, 'High'],
  ['AWS access key id (AKIA...)', /\bAKIA[0-9A-Z]{16}\b/, 'High'],
  ['Slack token (xoxb-/xoxp-...)', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, 'High'],
  ['GitHub token (ghp_/github_pat_)',
    /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/, 'High'],
  ['Supabase personal access token (sbp_...)', /\bsbp_[A-Za-z0-9]{20,}\b/, 'High'],
  ['Private key block (PEM)',
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, 'Critical'],
  ['Database URL with embedded password',
    /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s'":\/]+:[^\s'"@\/]{4,}@/, 'High'],
];

const PLACEHOLDER_VALUE =
  /^(your|xxx+|change-?me|example|placeholder|todo|required|password|secret|test|dummy|sample|redacted|<[^>]+>|\*+)$/i;

function looksLikePlaceholder(value) {
  return PLACEHOLDER_VALUE.test(value.trim())
    || /^(your|example|placeholder)[-_]/i.test(value);
}

/**
 * Decode a JWT payload without verifying the signature (static scan).
 * Returns the parsed claims object or null.
 */
function decodeJwtPayload(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(b64, 'base64').toString('utf8');
    const claims = JSON.parse(json);
    return claims && typeof claims === 'object' ? claims : null;
  } catch {
    return null;
  }
}

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

/**
 * JWT handling is role-aware: a Supabase anon key is public by design
 * (RLS is what protects the data) and is NOT a finding. A service_role
 * key bypasses RLS and is Critical anywhere. A hardcoded user
 * (authenticated) token is High. Unknown-role JWTs are Medium.
 */
function detectJwts(relFile, lines) {
  const out = [];
  lines.forEach((line, idx) => {
    JWT_RE.lastIndex = 0;
    let m;
    while ((m = JWT_RE.exec(line)) !== null) {
      const claims = decodeJwtPayload(m[0]);
      const role = claims && typeof claims.role === 'string' ? claims.role : null;
      if (role === 'anon') continue; // public by design
      if (role === 'service_role') {
        out.push(finding('SEC-02', 'Critical', relFile, idx + 1,
          'service-role-jwt-literal',
          'Supabase service_role key hardcoded as a literal (value redacted) — it bypasses Row Level Security.',
          'Move it to a server-only environment variable and rotate the key.'));
      } else if (role === 'authenticated') {
        out.push(finding('SEC-01', 'High', relFile, idx + 1,
          'hardcoded-user-jwt',
          'Hardcoded authenticated-user JWT (value redacted) — a live session token in source.',
          'Remove it, revoke the session, and obtain tokens at runtime.'));
      } else if (!claims || role === null) {
        out.push(finding('SEC-01', 'Medium', relFile, idx + 1,
          'hardcoded-jwt',
          'Hardcoded JWT literal (value redacted) — verify it is a public anon key and not a privileged token.',
          'If this is a Supabase anon key it is safe to expose; anything else belongs in an environment variable.'));
      }
    }
  });
  return out;
}

function detectHardcodedSecrets(relFile, lines) {
  const out = [];
  const isEnvFile = /^\.env(\..+)?$/.test(relFile.split('/').pop())
    && !/example|sample|template/.test(relFile);
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (/^\s*(\/\/|#|--|\*)/.test(line) && !/['"=]/.test(line)) return;

    // Known-shape secrets. In a real .env file a secret value is in
    // the right place (DEP-02 checks gitignore coverage instead), so
    // only the PEM block is flagged there.
    for (const [label, re, severity] of SECRET_PATTERNS) {
      const m = line.match(re);
      if (!m) continue;
      if (isEnvFile && !label.startsWith('Private key')) break;
      out.push(finding('SEC-01', severity, relFile, lineNo, 'hardcoded-secret',
        `${label} hardcoded (value redacted).`,
        'Move the secret to an environment variable read at runtime, and rotate the exposed value.'));
      return;
    }

    // Generic assignment: api_key = "..." (long value, not placeholder).
    const assign = line.match(
      /\b(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"`]([A-Za-z0-9_\-./+=]{20,})['"`]/i);
    if (assign && !looksLikePlaceholder(assign[2]) && !isEnvFile) {
      out.push(finding('SEC-01', 'High', relFile, lineNo, 'hardcoded-secret',
        'Generic API key / secret assigned a long literal value (value redacted).',
        'Move the secret to an environment variable read at runtime, and rotate the exposed value.'));
      return;
    }

    // Hardcoded password, with placeholder/label guards.
    const pw = line.match(/\b(password|passwd|pwd)\b\s*[:=]\s*['"`]([^'"`]{6,})['"`]/i);
    if (pw && !looksLikePlaceholder(pw[2]) && !isEnvFile
      && !/process\.env|import\.meta\.env/.test(line)) {
      out.push(finding('SEC-01', 'High', relFile, lineNo, 'hardcoded-password',
        'Hardcoded password assignment (value redacted).',
        'Move the password to an environment variable or secret manager, and rotate it.'));
      return;
    }

    // Env fallback literal: process.env.X || "long-secret-looking-value"
    // (a pattern AI generators write often; the old blanket
    // process.env skip missed it entirely).
    const fb = line.match(/\|\|\s*['"`]([^'"`\s]{16,})['"`]/);
    if (fb && /process\.env|import\.meta\.env/.test(line)
      && !/^https?:\/\//.test(fb[1]) && !looksLikePlaceholder(fb[1])
      && /[0-9]/.test(fb[1]) && /[A-Za-z]/.test(fb[1]) && !isEnvFile) {
      out.push(finding('SEC-01', 'High', relFile, lineNo, 'env-fallback-secret',
        'Environment variable falls back to a hardcoded secret-looking literal (value redacted) — the fallback ships in the code.',
        'Remove the literal fallback; fail fast when the env var is missing, and rotate the value.'));
      return;
    }

    // Split secret: "sk-" + "proj-..." fragments joined with +.
    if (/['"`][^'"`]*['"`]\s*\+/.test(line) && !isEnvFile) {
      const frags = [...line.matchAll(/['"`]([^'"`]*)['"`]/g)].map((x) => x[1]);
      if (frags.length >= 2) {
        const joined = frags.join('');
        for (const [label, re, severity] of SECRET_PATTERNS) {
          if (re.test(joined)) {
            out.push(finding('SEC-01', severity, relFile, lineNo, 'split-secret',
              `${label} assembled from string fragments (value redacted).`,
              'Move the secret to an environment variable read at runtime, and rotate the exposed value.'));
            return;
          }
        }
      }
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// SEC-02 — Supabase service_role exposure (reference-based)
// ---------------------------------------------------------------------------

function detectServiceRoleExposure(relFile, lines, text) {
  const out = [];
  const isClientSurface =
    (/^(components|src\/components)\//.test(relFile))
    || (/^(app|src\/app)\//.test(relFile) && !/\/(api)\//.test(relFile))
    || (/^pages\//.test(relFile) && !/^pages\/api\//.test(relFile))
    || (/\.(tsx|jsx)$/.test(relFile) && !/\/(api)\//.test(relFile));
  if (!/service_role|SERVICE_ROLE/i.test(text) && !/\bsupabaseAdmin\b/.test(text)) {
    return out;
  }
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    const isComment = /^\s*(\/\/|#|--|\*)/.test(line);
    if (/NEXT_PUBLIC_[A-Z0-9_]*SERVICE_ROLE/i.test(line)) {
      out.push(finding('SEC-02', 'Critical', relFile, lineNo,
        'service-role-public-env',
        'Supabase service_role key exposed via a NEXT_PUBLIC_ variable — it ships to every browser.',
        'Use the service_role key only in server-only code via a non-public env var.'));
      return;
    }
    if (isClientSurface && !isComment
      && (/service_role|SERVICE_ROLE/i.test(line) || /\bsupabaseAdmin\b/.test(line))) {
      out.push(finding('SEC-02', 'Critical', relFile, lineNo,
        'service-role-client-side',
        'service_role key referenced in client-side code — it bypasses Row Level Security and must never reach the browser.',
        'Move all service_role usage to server-only modules imported only by route handlers / server actions.'));
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// SEC-03 — Supabase RLS (schema-qualified names, cross-file coverage)
// ---------------------------------------------------------------------------

// Matches: CREATE TABLE [IF NOT EXISTS] [schema.]table
//          ALTER TABLE [ONLY] [schema.]table ENABLE ROW LEVEL SECURITY
const TABLE_NAME = String.raw`(?:"?[\w]+"?\.)?"?([\w]+)"?`;

function collectRlsEnabled(sqlTexts) {
  const enabled = new Set();
  const re = new RegExp(
    String.raw`ALTER\s+TABLE\s+(?:ONLY\s+)?` + TABLE_NAME
    + String.raw`\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY`, 'gi');
  for (const text of sqlTexts) {
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(text)) !== null) enabled.add(m[1].toLowerCase());
  }
  return enabled;
}

function detectRlsIssues(relFile, text, rlsEnabledGlobal) {
  const out = [];
  if (!/\.sql$/i.test(relFile)) return out;
  const lines = text.split('\n');
  const created = new Map();
  const createRe = new RegExp(
    String.raw`CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?` + TABLE_NAME, 'i');
  lines.forEach((line, idx) => {
    const ct = line.match(createRe);
    if (ct) created.set(ct[1].toLowerCase(), idx + 1);
  });
  const enabled = rlsEnabledGlobal || collectRlsEnabled([text]);
  for (const [table, lineNo] of created) {
    if (!enabled.has(table)) {
      out.push(finding('SEC-03', 'High', relFile, lineNo, 'rls-missing',
        `Table "${table}" is created without Row Level Security enabled in any scanned migration.`,
        `Add ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY; plus policies restricting rows to their owner (e.g. auth.uid() = user_id).`));
    }
  }
  const policyRe = /CREATE\s+POLICY[\s\S]*?;/gi;
  let pm;
  while ((pm = policyRe.exec(text)) !== null) {
    const stmt = pm[0];
    const lineNo = text.slice(0, pm.index).split('\n').length;
    if (/USING\s*\(\s*true\s*\)/i.test(stmt)) {
      out.push(finding('SEC-03', 'High', relFile, lineNo, 'rls-permissive-policy',
        'Permissive policy: USING (true) lets every anon/authenticated user access all rows.',
        'Restrict the policy, e.g. USING (auth.uid() = user_id), with a matching WITH CHECK for writes.'));
    } else if (/WITH\s+CHECK\s*\(\s*true\s*\)/i.test(stmt)) {
      out.push(finding('SEC-03', 'High', relFile, lineNo, 'rls-permissive-policy',
        'Permissive policy: WITH CHECK (true) lets any user insert/update any row.',
        'Restrict the check, e.g. WITH CHECK (auth.uid() = user_id).'));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// SEC-04 — CORS wildcard
// ---------------------------------------------------------------------------

function detectCorsIssues(relFile, lines) {
  const out = [];
  lines.forEach((line, idx) => {
    if (/Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*/.test(line)
      || /allow-origin['"]?\s*[:=]\s*['"]\*/i.test(line)
      || (/cors\s*\(/.test(line) && /origin\s*:\s*['"]\*['"]/.test(line))) {
      out.push(finding('SEC-04', 'Medium', relFile, idx + 1, 'cors-wildcard',
        'CORS allows any origin (`*`) — any website can call this API from a visitor\'s browser.',
        'Restrict Access-Control-Allow-Origin to the exact trusted origin(s).'));
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// SEC-05 — dangerous code patterns
// ---------------------------------------------------------------------------

const DANGEROUS_PATTERNS = [
  ['eval() — arbitrary code execution', /\beval\s*\(/, 'High'],
  ['innerHTML assignment — XSS risk', /\.innerHTML\s*=/, 'High'],
  ['insertAdjacentHTML — XSS risk', /\.insertAdjacentHTML\s*\(/, 'High'],
  ['document.write — XSS risk', /\bdocument\.write(ln)?\s*\(/, 'High'],
  ['dangerouslySetInnerHTML — XSS risk if content is untrusted',
    /dangerouslySetInnerHTML/, 'Medium'],
  ['new Function() — arbitrary code execution', /\bnew\s+Function\s*\(/, 'High'],
  ['SQL built by string interpolation/concatenation (heuristic)',
    /\b(query|execute|raw)\s*\(\s*[`'"][^`'"]*(\$\{|['"`]\s*\+)/, 'Medium'],
  ['SQL built by string concatenation (heuristic)',
    /\b(query|execute)\s*\([^)]*['"`]\s*\+/, 'Medium'],
];

function detectDangerousPatterns(relFile, lines) {
  const out = [];
  if (!/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(relFile)) return out;
  lines.forEach((line, idx) => {
    if (/^\s*(\/\/|#|--|\*)/.test(line)) return;
    for (const [label, re, severity] of DANGEROUS_PATTERNS) {
      if (re.test(line)) {
        out.push(finding('SEC-05', severity, relFile, idx + 1,
          'dangerous-pattern', label,
          /innerhtml|document\.write/i.test(label)
            ? 'Render untrusted content as text, or sanitize it (e.g. DOMPurify) before injecting as HTML.'
            : 'Remove dynamic code execution / string-built SQL; use safe parsers and parameterized queries.'));
        break;
      }
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// SEC-06 — secrets in logs
// ---------------------------------------------------------------------------

function detectSecretsInLogs(relFile, lines) {
  const out = [];
  lines.forEach((line, idx) => {
    if (!/console\.(log|info|debug|warn|error)\s*\(/.test(line)) return;
    // Strip string literals: console.log("token refreshed") is fine;
    // console.log(token) / console.log("token:", token) is not.
    const stripped = line.replace(/'[^']*'|"[^"]*"|`[^`]*`/g, '""');
    if (/\b(password|passwd|secret|token|api[_-]?key|service_role|authorization)\b/i.test(stripped)) {
      out.push(finding('SEC-06', 'Medium', relFile, idx + 1, 'secret-in-log',
        'Potentially sensitive value logged to the console.',
        'Remove secrets from log output; log only redacted identifiers.'));
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// SEC-07 — API route with no auth check (heuristic, Medium)
// ---------------------------------------------------------------------------

function detectUnauthenticatedRoutes(relFile, text) {
  const out = [];
  const isRoute = /(^|\/)app\/api\/.+\/route\.(ts|js|tsx|jsx)$/.test(relFile)
    || /(^|\/)pages\/api\/.+\.(ts|js)$/.test(relFile);
  if (!isRoute) return out;
  const mutating = /export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/.test(text)
    || /req\.method\s*===?\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(text);
  if (!mutating) return out;
  const hasAuth = /\b(auth|session|getUser|verify|clerk|nextauth|getServerSession|requireAuth|authorization)\b/i.test(text);
  if (!hasAuth) {
    out.push(finding('SEC-07', 'Medium', relFile, 1, 'api-route-no-auth',
      'Mutating API route with no visible authentication check (heuristic — verify manually; webhooks with signature checks are a legitimate exception).',
      'Verify the caller (session/JWT/signature) before mutating data, and check row ownership.'));
  }
  return out;
}

// ---------------------------------------------------------------------------
// File collection + suppression
// ---------------------------------------------------------------------------

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', 'coverage', '.turbo',
  'vendor', '.venv', 'venv', 'target', 'out', '.cache',
]);
const SCAN_EXTS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.sql', '.json',
  '.rules', '.yml', '.yaml', '.py',
]);
const SCAN_BASENAMES = new Set([
  'SKILL.md', 'CLAUDE.md', 'AGENTS.md', '.cursorrules',
]);
const MAX_FILE_BYTES = 1024 * 1024;

function collectFiles(rootDir) {
  const files = [];
  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(full);
      } else if (e.isFile()) {
        const ext = path.extname(e.name).toLowerCase();
        if (SCAN_EXTS.has(ext) || SCAN_BASENAMES.has(e.name)
          || /^\.env(\..+)?$/.test(e.name)) {
          files.push(full);
        }
      }
    }
  }
  walk(rootDir);
  return files.sort();
}

function loadIgnoreRules(rootDir) {
  const rules = [];
  let text = '';
  try {
    text = fs.readFileSync(path.join(rootDir, '.twinaudit-ignore'), 'utf8');
  } catch {
    return rules;
  }
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(.*?)(?::([A-Z]+-\d+))?$/);
    if (!m) continue;
    const target = m[1].trim();
    const ruleId = m[2] || null;
    if (/^[A-Z]+-\d+$/.test(target) && !ruleId) {
      rules.push({ path: null, ruleId: target });
    } else {
      rules.push({ path: target.replace(/\/$/, ''), ruleId });
    }
  }
  return rules;
}

function isSuppressed(f, ignoreRules, sourceLines) {
  for (const r of ignoreRules) {
    const pathMatch = r.path === null
      || f.file === r.path
      || f.file.startsWith(r.path + '/');
    const ruleMatch = r.ruleId === null || r.ruleId === f.id;
    if (pathMatch && ruleMatch) return true;
  }
  const lines = sourceLines.get(f.file);
  if (lines && lines[f.line - 1] && /twinaudit-ignore/.test(lines[f.line - 1])) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Scan orchestration
// ---------------------------------------------------------------------------

function scanProject(rootDir) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`not a directory: ${rootDir}`);
  }
  const files = collectFiles(absRoot);
  let gitignore = '';
  try {
    gitignore = fs.readFileSync(path.join(absRoot, '.gitignore'), 'utf8');
  } catch { gitignore = ''; }
  const ignoreRules = loadIgnoreRules(absRoot);

  // First pass: read files, collect SQL for cross-file RLS coverage.
  const docs = [];
  const sqlTexts = [];
  for (const full of files) {
    const rel = path.relative(absRoot, full).split(path.sep).join('/');
    let text;
    try {
      if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
      text = fs.readFileSync(full, 'utf8');
    } catch {
      continue;
    }
    if (text.includes('\0')) continue; // binary
    docs.push({ rel, text, lines: text.split('\n') });
    if (/\.sql$/i.test(rel)) sqlTexts.push(text);
  }
  const rlsEnabled = collectRlsEnabled(sqlTexts);

  const findings = [];
  const sourceLines = new Map();
  for (const { rel, text, lines } of docs) {
    sourceLines.set(rel, lines);
    findings.push(
      ...detectHardcodedSecrets(rel, lines),
      ...detectJwts(rel, lines),
      ...detectServiceRoleExposure(rel, lines, text),
      ...detectRlsIssues(rel, text, rlsEnabled),
      ...detectCorsIssues(rel, lines),
      ...detectDangerousPatterns(rel, lines),
      ...detectSecretsInLogs(rel, lines),
      ...detectUnauthenticatedRoutes(rel, text),
      ...agent.detectMcpConfig(rel, text, lines),
      ...agent.detectAgentPermissions(rel, text, lines),
      ...agent.detectAgentHooks(rel, text, lines),
      ...agent.detectSkillFiles(rel, text, lines),
      ...deploy.detectFirebaseRules(rel, text, lines),
      ...deploy.detectDeployment(rel, text, lines, { gitignore }),
      ...deploy.detectWorkflows(rel, text, lines),
    );
  }
  const kept = findings.filter((f) => !isSuppressed(f, ignoreRules, sourceLines));
  return { findings: kept, filesScanned: docs.length };
}

const SEVERITY_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };

function sortFindings(findings) {
  return [...findings].sort((a, b) =>
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
    || a.file.localeCompare(b.file)
    || a.line - b.line
    || a.id.localeCompare(b.id));
}

function summarize(findings) {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

function exitCodeFor(findings) {
  return findings.some((f) => f.severity === 'Critical' || f.severity === 'High') ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

function formatText(rootDir, result) {
  const { findings, filesScanned } = result;
  const counts = summarize(findings);
  const lines = [];
  lines.push(`twinaudit v${VERSION} — scan of ${rootDir}`);
  lines.push(`Files scanned: ${filesScanned}`);
  lines.push(`Findings: ${findings.length} (Critical ${counts.Critical}, `
    + `High ${counts.High}, Medium ${counts.Medium}, Low ${counts.Low})`);
  lines.push('');
  if (findings.length === 0) {
    lines.push('No findings. (Heuristic static scan — not a full security audit.)');
    return lines.join('\n');
  }
  for (const f of sortFindings(findings)) {
    lines.push(`[${f.severity}] ${f.id} ${f.file}:${f.line} — ${f.message}`);
    lines.push(`         Fix: ${f.recommendation}`);
  }
  lines.push('');
  lines.push('Note: heuristic static scan, run locally. Verify each finding '
    + 'manually; this is not a penetration test or a full manual audit.');
  return lines.join('\n');
}

function formatMarkdown(rootDir, result) {
  const { findings, filesScanned } = result;
  const counts = summarize(findings);
  const lines = [];
  lines.push(`# twinaudit report — \`${rootDir}\``);
  lines.push('');
  lines.push(`- Scanner: twinaudit v${VERSION} (heuristic static scan, local/offline)`);
  lines.push(`- Files scanned: ${filesScanned}`);
  lines.push(`- Findings: ${findings.length} (Critical ${counts.Critical}, `
    + `High ${counts.High}, Medium ${counts.Medium}, Low ${counts.Low})`);
  lines.push('');
  if (findings.length === 0) {
    lines.push('No findings.');
    return lines.join('\n');
  }
  lines.push('| Severity | Rule | Location | Finding | Recommendation |');
  lines.push('|---|---|---|---|---|');
  for (const f of sortFindings(findings)) {
    const esc = (s) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');
    lines.push(`| ${f.severity} | ${f.id} | ${f.file}:${f.line} | `
      + `${esc(f.message)} | ${esc(f.recommendation)} |`);
  }
  lines.push('');
  lines.push('> Heuristic static scan — verify each finding manually. '
    + 'Not a penetration test or a full manual audit.');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function printHelp() {
  console.log(`twinaudit v${VERSION} — local, offline, read-only security scan
for AI-built apps AND the agent around them (MCP config, agent
permissions, agent hooks, SKILL.md). Nothing is executed or uploaded.

Usage:
  twinaudit <project-dir> [--json] [--format md] [--out FILE]
  twinaudit --help
  twinaudit --version

Options:
  --json        print findings as JSON
  --format md   print findings as Markdown
  --out FILE    also write the report to FILE

Exit code:
  0  no High/Critical findings
  1  at least one High or Critical finding
  2  usage or I/O error

Rules: SEC-01 secrets, SEC-02 service_role, SEC-03 RLS, SEC-04 CORS,
SEC-05 dangerous patterns, SEC-06 secrets in logs, SEC-07 unauthenticated
API routes, AGT-01 MCP config, AGT-02 agent permissions, AGT-03 agent
hooks, AGT-04 SKILL.md/instruction files, DEP-01 Firebase rules,
DEP-02 env/deployment, DEP-03 GitHub Actions.

Suppression: .twinaudit-ignore in the scanned root (RULE-ID, path, or
path:RULE-ID per line), or an inline twinaudit-ignore comment.`);
}

function main(argv) {
  const args = argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    return 0;
  }
  if (args.includes('--version') || args.includes('-v')) {
    console.log(`twinaudit v${VERSION}`);
    return 0;
  }
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--format' || a === '--out') { i++; continue; }
    if (a.startsWith('--')) continue;
    positional.push(a);
  }
  const wantJson = args.includes('--json');
  const mdIdx = args.indexOf('--format');
  const wantMd = mdIdx !== -1 && args[mdIdx + 1] === 'md';
  const outIdx = args.indexOf('--out');
  const outFile = outIdx !== -1 ? args[outIdx + 1] : null;

  if (positional.length !== 1) {
    console.error('Usage: twinaudit <project-dir> [--json] [--format md] [--out FILE]');
    return 2;
  }
  const target = positional[0];
  let result;
  try {
    result = scanProject(target);
  } catch (err) {
    console.error(`twinaudit: ${err.message}`);
    return 2;
  }
  let output;
  if (wantJson) {
    output = JSON.stringify({
      scanner: `twinaudit v${VERSION}`,
      target,
      filesScanned: result.filesScanned,
      summary: summarize(result.findings),
      findings: sortFindings(result.findings),
    }, null, 2);
  } else if (wantMd) {
    output = formatMarkdown(target, result);
  } else {
    output = formatText(target, result);
  }
  console.log(output);
  if (outFile) {
    try {
      fs.writeFileSync(outFile, output + '\n', 'utf8');
    } catch (err) {
      console.error(`twinaudit: cannot write ${outFile}: ${err.message}`);
      return 2;
    }
  }
  return exitCodeFor(result.findings);
}

if (require.main === module) {
  process.exitCode = main(process.argv);
}

module.exports = {
  VERSION,
  scanProject,
  detectHardcodedSecrets,
  detectJwts,
  decodeJwtPayload,
  detectServiceRoleExposure,
  detectRlsIssues,
  collectRlsEnabled,
  detectCorsIssues,
  detectDangerousPatterns,
  detectSecretsInLogs,
  detectUnauthenticatedRoutes,
  summarize,
  exitCodeFor,
  formatText,
  formatMarkdown,
};
