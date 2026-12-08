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
 *   twinaudit <project-dir> [--json] [--format text|md|json]
 *            [--out FILE] [--no-ignore]
 *   twinaudit --help | --version
 *
 * Exit code: 0 = no High/Critical findings; 1 = at least one
 * High/Critical finding; 2 = usage / I/O error.
 *
 * Suppression: a `.twinaudit-ignore` file in the scanned root with
 * one entry per line — `RULE-ID`, `path/to/file`, or
 * `path/to/file:RULE-ID` — or an inline `twinaudit-ignore` comment
 * on the flagged line. Suppressed findings are counted in every
 * report format, and `--no-ignore` disables suppression entirely.
 * Files that cannot be scanned (too large, binary, symlink,
 * unreadable, skipped directory) are likewise counted with reasons.
 * `--out` must point outside the scanned directory.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const agent = require('./checks-agent');
const deploy = require('./checks-deploy');

const VERSION = '0.2.0';

// finding() is defined after SECRET_PATTERNS/JWT_RE below: every finding
// is redacted at creation so a secret-shaped file name, table name, or
// server name can never reach a report (TA-01).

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
  ['Google API key (AIza...)', /\bAIza[0-9A-Za-z_-]{35}\b/, 'High'],
  ['Bearer token literal',
    /\bBearer\s+[A-Za-z0-9._~+\/-]{20,}={0,2}\b/, 'High'],
  ['Database URL with embedded password',
    /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s'":\/]+:[^\s'"@\/]{4,}@/, 'High'],
];

const PLACEHOLDER_VALUE =
  /^(your|xxx+|change-?me|example|placeholder|todo|required|password|secret|test|dummy|sample|redacted|<[^>]+>|\*+)$/i;

function looksLikePlaceholder(value) {
  return PLACEHOLDER_VALUE.test(value.trim())
    || /^(your|example|placeholder)[-_]/i.test(value);
}

// Real-repo evaluation (Syarat 3, 2026-12-08): known-shape patterns also
// match documented placeholders — Bearer your_..., and database URLs
// for a local dev database (postgres:postgres@localhost) that fill
// .env.example / CI / test files. A match is a placeholder only when
// the value itself says so; a remote host with a non-placeholder
// password still flags.
const PLACEHOLDER_PASSWORDS = new Set([
  'postgres', 'password', 'passwd', 'example', 'changeme', 'change-me',
  'placeholder', 'your-password', 'your_password', 'secret', 'test',
  'dummy', 'sample', 'redacted', 'admin', 'root', 'dev', 'local',
]);
function isPlaceholderKnownShape(label, line, match) {
  if (label.startsWith('Bearer')) {
    const token = match[0].replace(/^Bearer\s+/i, '');
    return looksLikePlaceholder(token)
      || /^(your|example|placeholder|xxx+|test|dummy|sample|wrong|invalid|fake)[-_]/i.test(token)
      || /(^|[-_])(wrong|invalid|fake|dummy|example)([-_]|$)/i.test(token)
      || token.includes('<');
  }
  if (label.startsWith('Database URL')) {
    const rest = line.slice(match.index);
    const m = rest.match(
      /^[a-z][a-z0-9+.-]*:\/\/([^:\s'"\/]+):([^\s'"@\/]+)@([^\s'":\/]+)/i);
    if (!m) return false;
    const [, , pw, host] = m;
    const localHost = /^(localhost|127\.0\.0\.1|\[::1\]|::1)$/i.test(host)
      || /\.local$/i.test(host);
    return localHost
      || PLACEHOLDER_PASSWORDS.has(pw.toLowerCase())
      || looksLikePlaceholder(pw)
      || pw.includes('[') || pw.includes('<');
  }
  return false;
}

// Heuristic classes (generic assignment / password / env fallback) are
// suppressed in test paths: test fixtures use throwaway credentials
// for example.com accounts, and flagging them drowned real findings
// in the real-repo evaluation. Known-shape secrets (sk_live_ etc.)
// are still flagged everywhere, including tests.
function isTestPath(relFile) {
  return /(^|\/)(tests?|e2e|__tests__|fixtures?)(\/|$)/i.test(relFile)
    || /\.(test|spec)\.[a-z]+$/i.test(relFile)
    || /(^|\/)conformance\.[a-z]+$/i.test(relFile);
}

// Firebase Web API key calibration (final, 2026-12-08): an AIza key is
// a public project identifier ONLY in a specifically recognizable
// Firebase Web Client config. The word "firebase" anywhere in the
// file is NOT enough — a server file that merely mentions Firebase
// (or imports firebase-admin) must not exempt a Google API key.
// Exemption requires every AIza value on the line to be assigned to
// `apiKey` inside a config carrying a strong web-client marker, or
// assigned to the public NEXT_PUBLIC_FIREBASE_API_KEY variable.
const FIREBASE_WEB_CONFIG_MARKERS = [
  /\bfirebaseConfig\b/,
  /authDomain\s*[:=]\s*['"`][^'"`]*\.firebaseapp\.com['"`]/,
  /storageBucket\s*[:=]\s*['"`][^'"`]*\.(?:appspot\.com|firebasestorage\.app)['"`]/,
  /messagingSenderId\s*[:=]\s*['"`]?\d{6,}['"`]?/,
  /appId\s*[:=]\s*['"`]1:\d+:web:[0-9a-z]+['"`]/i,
  /(?:from\s+|require\(\s*)['"]firebase\/app['"]/,
];
function isExemptFirebaseWebKey(lines, line) {
  const keys = [...line.matchAll(/\bAIza[0-9A-Za-z_-]{35}\b/g)];
  if (!keys.length) return false;
  const assigned = [...line.matchAll(
    /\b(apiKey|NEXT_PUBLIC_FIREBASE_API_KEY)\b\s*[:=]\s*['"`](AIza[0-9A-Za-z_-]{35})['"`]/g)];
  if (assigned.length !== keys.length) return false;
  if (assigned.every((m) => m[1] === 'NEXT_PUBLIC_FIREBASE_API_KEY')) {
    return true;
  }
  const text = lines.join('\n');
  if (/firebase-admin/.test(text)) return false; // server SDK, not web client
  return FIREBASE_WEB_CONFIG_MARKERS.some((re) => re.test(text));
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
 * TA-01: redact secret-shaped substrings from any string that can reach
 * a report — file paths, the scan target, table/server/env names inside
 * messages. Known credential shapes and JWTs are always replaced; very
 * long opaque tokens (>= 40 chars) are replaced when they look like
 * credentials (mixed case, long hex, single-segment letter+digit),
 * while word-like labels such as long migration file names stay
 * readable. Normal
 * message wording (including public prefixes like "sk-...") is untouched
 * because the patterns require a full credential body.
 */
function redactSecrets(value) {
  let out = String(value == null ? '' : value);
  for (const [, re] of SECRET_PATTERNS) {
    out = out.replace(new RegExp(re.source, 'g'), '[redacted]');
  }
  out = out.replace(new RegExp(JWT_RE.source, 'g'), '[redacted]');
  // Long opaque tokens are redacted only when they look like
  // credentials, not labels: a word-like name (lowercase word/digit
  // segments joined by _ or -, e.g. a long SQL migration file name)
  // is a label and stays readable. Mixed-case tokens, long hex, and
  // single-segment letter+digit tokens are treated as secrets.
  out = out.replace(/\b[A-Za-z0-9_-]{40,}\b/g, (tok) => {
    const segments = tok.split(/[_-]/).filter(Boolean);
    const wordLike = segments.length > 1
      && segments.every((seg) => /^[a-z]+$/.test(seg) || /^[0-9]+$/.test(seg));
    return wordLike ? tok : '[redacted]';
  });
  return out;
}

function finding(id, severity, file, line, rule, message, recommendation) {
  return {
    id, severity,
    file: redactSecrets(file),
    line,
    rule,
    message: redactSecrets(message),
    recommendation: redactSecrets(recommendation),
  };
}

/** Redact a finding produced by checks-agent/checks-deploy (TA-01). */
function sanitizeFinding(f) {
  return {
    ...f,
    file: redactSecrets(f.file),
    message: redactSecrets(f.message),
    recommendation: redactSecrets(f.recommendation),
  };
}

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
  // A Firebase Web API key (AIza...) identifies the project; it is
  // public by design in a specifically recognizable Firebase Web
  // Client config (see isExemptFirebaseWebKey) and grants no admin
  // privilege by itself. The same key shape anywhere else — including
  // a server file that merely mentions Firebase — is still flagged,
  // and server credentials (firebase-admin, service-account private
  // keys) are unaffected.
  const base = relFile.split('/').pop();
  const isEnvFile = (/^\.env(\..+)?$/.test(base) || base === '.envrc')
    && !/example|sample|template/.test(relFile);
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    const isCommentLine = /^\s*(\/\/|#|--|\*)/.test(line);

    // Known-shape secrets. In a real .env file a secret value is in
    // the right place (DEP-02 checks gitignore coverage instead), so
    // only the PEM block is flagged there. TA-14: a known-shape secret
    // in a comment is still a committed secret, so comments are NOT
    // skipped for this class; every distinct pattern on the line is
    // reported (two secrets on one line = two findings).
    let foundKnown = false;
    for (const [label, re, severity] of SECRET_PATTERNS) {
      const matches = [...line.matchAll(new RegExp(re.source, 'gi'))];
      if (!matches.some((m) => !isPlaceholderKnownShape(label, line, m))) {
        continue;
      }
      if (isEnvFile && !label.startsWith('Private key')) continue;
      if (label.startsWith('Google API key')
        && isExemptFirebaseWebKey(lines, line)) continue;
      out.push(finding('SEC-01', severity, relFile, lineNo, 'hardcoded-secret',
        `${label} hardcoded (value redacted).`,
        'Move the secret to an environment variable read at runtime, and rotate the exposed value.'));
      foundKnown = true;
    }
    if (foundKnown) return;
    // Heuristic classes below stay comment-guarded: a plain comment
    // discussing `password = "..."` is documentation, not a credential.
    if (isCommentLine && !/['"=]/.test(line)) return;

    // Generic assignment: api_key = "..." (long value, not placeholder).
    // TA-14: bare token/secret and aws_secret_access_key names included;
    // for the bare names the value must mix letters and digits so CSS
    // class names and slugs are not flagged.
    const assign = line.match(
      /\b(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|token|secret)\b\s*[:=]\s*['"`]([A-Za-z0-9_\-./+=~]{20,})['"`]/i);
    const firebaseWebKey = /^AIza[0-9A-Za-z_-]{35}$/.test(assign ? assign[2] : '')
      && isExemptFirebaseWebKey(lines, line);
    if (assign && !firebaseWebKey && !looksLikePlaceholder(assign[2]) && !isEnvFile
      && !isTestPath(relFile) && !/\bexample\b/i.test(line)
      && (!/^(token|secret)$/i.test(assign[1])
        || (/[0-9]/.test(assign[2]) && /[A-Za-z]/.test(assign[2])))) {
      out.push(finding('SEC-01', 'High', relFile, lineNo, 'hardcoded-secret',
        'Generic API key / secret assigned a long literal value (value redacted).',
        'Move the secret to an environment variable read at runtime, and rotate the exposed value.'));
      return;
    }

    // Hardcoded password, with placeholder/label guards.
    const pw = line.match(/\b(password|passwd|pwd)\b\s*[:=]\s*['"`]([^'"`]{6,})['"`]/i);
    // A CLI flag being parsed ("--password=") is not a hardcoded value.
    const pwIsFlag = pw && line[pw.index - 1] === '-';
    if (pw && !pwIsFlag && !looksLikePlaceholder(pw[2]) && !isEnvFile
      && !isTestPath(relFile)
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
      && !/^[a-z][a-z0-9+.-]*:\/\//i.test(fb[1])
      && !looksLikePlaceholder(fb[1]) && !isTestPath(relFile)
      && /[0-9]/.test(fb[1]) && /[A-Za-z]/.test(fb[1]) && !isEnvFile) {
      out.push(finding('SEC-01', 'High', relFile, lineNo, 'env-fallback-secret',
        'Environment variable falls back to a hardcoded secret-looking literal (value redacted) — the fallback ships in the code.',
        'Remove the literal fallback; fail fast when the env var is missing, and rotate the value.'));
      return;
    }

    // TA-14: template-literal split: `sk-${rest}` — the prefix is in
    // source and the remainder is interpolated; flag for review.
    if (/`[^`]*\b(sk-|sk_live_|rk_live_|ghp_|github_pat_|sbp_)\$\{/.test(line)
      && !isEnvFile) {
      out.push(finding('SEC-01', 'Medium', relFile, lineNo,
        'split-secret-template',
        'Credential prefix assembled via template literal (value redacted) — verify the interpolated part is not a hardcoded secret fragment.',
        'Move the whole secret to an environment variable read at runtime.'));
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
    const codeOnly = line.replace(/'[^']*'|"[^"]*"|`[^`]*`/g, '""');
    if (isClientSurface && !isComment
      && (/service_role|SERVICE_ROLE/i.test(codeOnly) || /\bsupabaseAdmin\b/.test(codeOnly))) {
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

// TA-06: RLS analysis is schema-aware and comment/string-blind.
// Comments and string literals are blanked out (offsets and newlines
// preserved) before any regex runs, so `-- alter table x enable ...`
// or a string containing that text cannot fake coverage, and a policy
// inside a comment is not a finding. Table identity is the qualified
// `schema.table` key with `public` as the default schema, so enabling
// RLS on public.posts does not cover private.posts.
function stripSqlCommentsAndStrings(text) {
  const chars = text.split('');
  const blank = (a, b) => {
    for (let i = a; i < b && i < chars.length; i++) {
      if (chars[i] !== '\n') chars[i] = ' ';
    }
  };
  let i = 0;
  while (i < text.length) {
    const two = text.slice(i, i + 2);
    if (two === '--') {
      let j = text.indexOf('\n', i);
      if (j < 0) j = text.length;
      blank(i, j); i = j;
    } else if (two === '/*') {
      let j = text.indexOf('*/', i + 2);
      j = j < 0 ? text.length : j + 2;
      blank(i, j); i = j;
    } else if (text[i] === "'") {
      let j = i + 1;
      while (j < text.length) {
        if (text[j] === "'") {
          if (text[j + 1] === "'") { j += 2; continue; } // '' escape
          j++; break;
        }
        j++;
      }
      // Keep the quotes so '' = '' tautologies stay recognizable.
      blank(i + 1, Math.max(i + 1, j - 1)); i = j;
    } else if (text[i] === '$') {
      const m = text.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (m) {
        const tag = m[0];
        let j = text.indexOf(tag, i + tag.length);
        j = j < 0 ? text.length : j + tag.length;
        blank(i, j); i = j;
      } else i++;
    } else i++;
  }
  return chars.join('');
}

// [schema.]table with optional quoting; captures (schema, table).
const TABLE_NAME = String.raw`(?:"?([\w]+)"?\s*\.\s*)?"?([\w]+)"?`;
const tableKey = (schema, table) =>
  `${(schema || 'public').toLowerCase()}.${table.toLowerCase()}`;

/**
 * Final RLS-enabled set after applying ENABLE/DISABLE in order across
 * the given SQL texts (scan order = migration order). A DISABLE after
 * an ENABLE removes coverage (TA-06).
 */
function collectRlsEnabled(sqlTexts) {
  const enabled = new Set();
  const re = new RegExp(
    String.raw`ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + TABLE_NAME
    + String.raw`\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY`, 'gi');
  for (const text of sqlTexts) {
    const stripped = stripSqlCommentsAndStrings(text);
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(stripped)) !== null) {
      const key = tableKey(m[1], m[2]);
      if (m[3].toUpperCase() === 'ENABLE') enabled.add(key);
      else enabled.delete(key);
    }
  }
  return enabled;
}

// Accept legacy bare table names ('posts' = public.posts) alongside
// qualified keys, so callers/tests passing either form work.
function normalizeRlsEnabled(set) {
  const out = new Set();
  for (const k of set || []) {
    const key = String(k).toLowerCase();
    out.add(key.includes('.') ? key : `public.${key}`);
  }
  return out;
}

// TA-07: permissive clause = true as the whole condition or as an OR
// disjunct, or a plain tautology (1 = 1, '' = '' after string blanking).
function permissiveClause(stmt, keyword) {
  const kw = keyword.replace(' ', String.raw`\s+`);
  return new RegExp(String.raw`\b${kw}\s*\(\s*true\s*(\)|\|\||\bOR\b)`, 'i').test(stmt)
    || new RegExp(String.raw`\b${kw}\s*\([^;]*?\bOR\s+true\s*\)`, 'i').test(stmt)
    || new RegExp(String.raw`\b${kw}\s*\(\s*1\s*=\s*1\s*\)`, 'i').test(stmt)
    || new RegExp(String.raw`\b${kw}\s*\(\s*''\s*=\s*''\s*\)`, 'i').test(stmt);
}

// Tables dropped in any scanned migration are not a live RLS gap
// (real-repo evaluation: a table created in 2023 and dropped in a
// later migration was still flagged). Limitation: a table dropped
// and later recreated without RLS would be missed.
function collectDroppedTables(sqlTexts) {
  const dropped = new Set();
  const re = new RegExp(
    String.raw`DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?` + TABLE_NAME, 'gi');
  for (const text of sqlTexts) {
    const stripped = stripSqlCommentsAndStrings(text);
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(stripped)) !== null) {
      dropped.add(tableKey(m[1], m[2]));
    }
  }
  return dropped;
}

function detectRlsIssues(relFile, text, rlsEnabledGlobal, droppedGlobal) {
  const out = [];
  if (!/\.sql$/i.test(relFile)) return out;
  const stripped = stripSqlCommentsAndStrings(text);
  const lineOfIdx = (idx) => stripped.slice(0, idx).split('\n').length;
  const created = new Map(); // key -> {line, display}; first CREATE wins
  const createRe = new RegExp(
    String.raw`CREATE\s+(?:GLOBAL\s+|LOCAL\s+)?(?:TEMP\s+|TEMPORARY\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?`
    + TABLE_NAME, 'gi');
  let cm;
  while ((cm = createRe.exec(stripped)) !== null) {
    const key = tableKey(cm[1], cm[2]);
    if (!created.has(key)) {
      created.set(key, { line: lineOfIdx(cm.index), display: key });
    }
  }
  const enabled = normalizeRlsEnabled(
    rlsEnabledGlobal || collectRlsEnabled([text]));
  const dropped = normalizeRlsEnabled(
    droppedGlobal || collectDroppedTables([text]));
  for (const [key, info] of created) {
    if (!enabled.has(key) && !dropped.has(key)) {
      out.push(finding('SEC-03', 'High', relFile, info.line, 'rls-missing',
        `Table "${info.display}" is created without Row Level Security enabled in any scanned migration.`,
        `Add ALTER TABLE ${info.display} ENABLE ROW LEVEL SECURITY; plus policies restricting rows to their owner (e.g. auth.uid() = user_id).`));
    }
  }
  // TA-07: a policy at EOF without ';' is still a policy.
  const policyRe = /CREATE\s+POLICY[\s\S]*?(?:;|(?=\bCREATE\s+POLICY\b)|$)/gi;
  let pm;
  while ((pm = policyRe.exec(stripped)) !== null) {
    const stmt = pm[0];
    if (stmt.trim().length < 'CREATE POLICY'.length + 1) continue;
    // A permissive policy restricted TO service_role (or another
    // privileged server-only role) is the normal Supabase pattern:
    // service_role bypasses RLS by design, so USING (true) there
    // exposes nothing to anon/authenticated. Only skip when every
    // named role is privileged; no TO clause defaults to PUBLIC.
    const toMatch = stmt.match(
      /\bTO\s+([a-z_,\s"]+?)(?=\bUSING\b|\bWITH\b|;|$)/i);
    if (toMatch) {
      const roles = toMatch[1].split(',')
        .map((r) => r.trim().replace(/"/g, '').toLowerCase())
        .filter(Boolean);
      const privileged = new Set([
        'service_role', 'postgres', 'supabase_admin',
        'supabase_auth_admin',
      ]);
      if (roles.length > 0 && roles.every((r) => privileged.has(r))) {
        continue;
      }
    }
    const lineNo = lineOfIdx(pm.index);
    if (permissiveClause(stmt, 'USING')) {
      out.push(finding('SEC-03', 'High', relFile, lineNo, 'rls-permissive-policy',
        'Permissive policy: USING (true) or an equivalent tautology lets every anon/authenticated user access all rows.',
        'Restrict the policy, e.g. USING (auth.uid() = user_id), with a matching WITH CHECK for writes.'));
    } else if (permissiveClause(stmt, 'WITH CHECK')) {
      out.push(finding('SEC-03', 'High', relFile, lineNo, 'rls-permissive-policy',
        'Permissive policy: WITH CHECK (true) or an equivalent tautology lets any user insert/update any row.',
        'Restrict the check, e.g. WITH CHECK (auth.uid() = user_id).'));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// SEC-04 — CORS wildcard
// ---------------------------------------------------------------------------

function detectCorsIssues(relFile, lines, text) {
  const out = [];
  const full = text || lines.join('\n');
  const lineOfIdx = (idx) => full.slice(0, idx).split('\n').length;
  lines.forEach((line, idx) => {
    if (/Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*/.test(line)
      || /allow-origin['"]?\s*[:=]\s*['"]\*/i.test(line)) {
      out.push(finding('SEC-04', 'Medium', relFile, idx + 1, 'cors-wildcard',
        'CORS allows any origin (`*`) — any website can call this API from a visitor\'s browser.',
        'Restrict Access-Control-Allow-Origin to the exact trusted origin(s).'));
    }
  });
  // cors({ ... }) blocks may span lines (TA-15).
  const blockRe = /\bcors\s*\(\s*\{([\s\S]*?)\}\s*\)/g;
  let m;
  while ((m = blockRe.exec(full)) !== null) {
    if (/origin\s*:\s*['"]\*['"]/.test(m[1])) {
      out.push(finding('SEC-04', 'Medium', relFile, lineOfIdx(m.index),
        'cors-wildcard',
        'CORS allows any origin (`*`) — any website can call this API from a visitor\'s browser.',
        'Restrict Access-Control-Allow-Origin to the exact trusted origin(s).'));
    } else if (/origin\s*:\s*true\b/.test(m[1])) {
      out.push(finding('SEC-04', 'Medium', relFile, lineOfIdx(m.index),
        'cors-reflect-origin',
        'CORS reflects any request origin (origin: true) — equivalent to a wildcard when credentials are allowed.',
        'Restrict CORS to the exact trusted origin(s).'));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// SEC-05 — dangerous code patterns
// ---------------------------------------------------------------------------

// [label, regex, severity, stripStrings]. TA-15: code patterns are
// matched with string literals blanked so `const s = 'eval('` is not a
// finding; SQL-construction patterns need the strings, so they match raw.
const DANGEROUS_PATTERNS = [
  ['eval() — arbitrary code execution', /(?<![\w$.])[e]val\s*\(/, 'High', true],
  ['innerHTML assignment — XSS risk', /\.innerHTML\s*=/, 'High', true],
  ['insertAdjacentHTML — XSS risk', /\.insertAdjacentHTML\s*\(/, 'High', true],
  ['document.write — XSS risk', /\bdocument\.write(ln)?\s*\(/, 'High', true],
  ['dangerouslySetInnerHTML — XSS risk if content is untrusted',
    /dangerouslySetInnerHTML/, 'Medium', true],
  ['new Function() — arbitrary code execution', /\bnew\s+Function\s*\(/, 'High', true],
  ['SQL built by string interpolation/concatenation (heuristic)',
    /\b(query|execute|raw)\s*\(\s*[`'"][^`'"]*(\$\{|['"`]\s*\+)/, 'Medium', false],
  ['SQL built by string concatenation (heuristic)',
    /\b(query|execute)\s*\([^)]*['"`]\s*\+/, 'Medium', false],
];
const PYTHON_DANGEROUS_PATTERNS = [
  ['eval() — arbitrary code execution', /(?<![\w$.])[e]val\s*\(/, 'High', true],
  ['exec() — arbitrary code execution', /\bexec\s*\(/, 'High', true],
  ['os.system() — shell command execution', /\bos\.system\s*\(/, 'High', true],
  ['subprocess with shell=True — shell injection risk',
    /\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True/, 'High', false],
  ['pickle.loads() — unsafe deserialization', /\bpickle\.loads?\s*\(/, 'High', true],
];

function stripStringsAndLineComment(line) {
  const noStrings = line.replace(/'[^']*'|"[^"]*"|`[^`]*`/g, '""');
  const cut = noStrings.indexOf('//');
  return cut >= 0 ? noStrings.slice(0, cut) : noStrings;
}

function detectDangerousPatterns(relFile, lines) {
  const out = [];
  const isJs = /\.(js|jsx|ts|tsx|mjs|cjs)$/.test(relFile);
  const isPy = /\.py$/.test(relFile);
  if (!isJs && !isPy) return out;
  const patterns = isPy ? PYTHON_DANGEROUS_PATTERNS : DANGEROUS_PATTERNS;
  lines.forEach((line, idx) => {
    if (/^\s*(\/\/|#|--|\*)/.test(line)) return;
    const codeOnly = stripStringsAndLineComment(line);
    for (const [label, re, severity, strip] of patterns) {
      // A definition of the eval method (mock in tests) is not a call.
      if (label.startsWith('eval()')
        && (/^\s*(async\s+def|def|async\s+function|function)\s+[e]val\s*\(/.test(codeOnly)
          || /^\s*(async\s+)?[e]val\s*\([^)]*\)\s*\{/.test(codeOnly))) {
        continue;
      }
      if (re.test(strip ? codeOnly : line)) {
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
  // TA-15: modern Next.js handlers are often arrow exports.
  const mutating = /export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/.test(text)
    || /export\s+(const|let|var)\s+(POST|PUT|PATCH|DELETE)\b/.test(text)
    || /req\.method\s*===?\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(text);
  if (!mutating) return out;
  // TA-15: `// auth TODO` is not an auth check — search code only.
  const codeOnly = text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .split('\n').map((l) => {
      // Drop // comments but keep string contents (headers.get(
      // 'authorization') is an auth check; // auth TODO is not).
      let quote = null;
      for (let i = 0; i < l.length; i++) {
        const ch = l[i];
        if (quote) { if (ch === quote && l[i - 1] !== '\\') quote = null; }
        else if (ch === "'" || ch === '"' || ch === '`') quote = ch;
        else if (ch === '/' && l[i + 1] === '/') return l.slice(0, i);
      }
      return l;
    }).join('\n');
  const hasAuth = /\b(auth|session|getUser|verify|clerk|nextauth|getServerSession|requireAuth|authorization)\b/i.test(codeOnly);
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
  'SKILL.md', 'CLAUDE.md', 'AGENTS.md', '.cursorrules', '.envrc',
]);
const MAX_FILE_BYTES = 1024 * 1024;

function isScannableName(name) {
  const ext = path.extname(name).toLowerCase();
  return SCAN_EXTS.has(ext) || SCAN_BASENAMES.has(name)
    || /^\.env(\..+)?$/.test(name);
}

/**
 * TA-05: nothing is skipped silently. Returns the files to scan plus
 * a skipped list with a reason per entry: symlink (never followed —
 * content outside the root must not leak in), skipped-directory,
 * unreadable, not-regular-file. Size/binary reasons are added by
 * scanProject when reading. Files whose extension is outside the
 * documented coverage are not counted here; they are out of scope by
 * design, not skipped.
 */
function collectFiles(rootDir) {
  const files = [];
  const skipped = [];
  function walk(dir, relBase) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      skipped.push({ file: relBase || '.', reason: 'unreadable' });
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      const rel = relBase ? `${relBase}/${e.name}` : e.name;
      if (e.isSymbolicLink()) {
        skipped.push({ file: rel, reason: 'symlink' });
      } else if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) {
          skipped.push({ file: rel, reason: 'skipped-directory' });
        } else walk(full, rel);
      } else if (e.isFile()) {
        if (isScannableName(e.name)) files.push(full);
      } else if (isScannableName(e.name)) {
        skipped.push({ file: rel, reason: 'not-regular-file' });
      }
    }
  }
  walk(rootDir, '');
  files.sort();
  skipped.sort((a, b) => a.file.localeCompare(b.file));
  return { files, skipped };
}

// Read a root-level control file without following a symlink: a
// symlinked .twinaudit-ignore/.gitignore would let content outside
// the scanned root steer the scan.
function readRootFileNoFollow(rootDir, name) {
  const full = path.join(rootDir, name);
  try {
    if (fs.lstatSync(full).isSymbolicLink()) return '';
    return fs.readFileSync(full, 'utf8');
  } catch {
    return '';
  }
}

function loadIgnoreRules(rootDir) {
  const rules = [];
  const text = readRootFileNoFollow(rootDir, '.twinaudit-ignore');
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

/**
 * TA-02: inline suppression only from a comment, never from a string
 * literal. String literals are blanked first, then a comment marker
 * (//, #, --, /*, <!--) must precede `twinaudit-ignore` on the line.
 * Static limit: multi-line template literals and apostrophes inside
 * comments can confuse the blanking; the .twinaudit-ignore file and
 * --no-ignore remain the auditable paths.
 */
function hasInlineIgnore(line) {
  const noStrings = line.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g, '""');
  return /(?:\/\/|#|--|<!--|\/\*)[^\n]*\btwinaudit-ignore\b/.test(noStrings);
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
  if (lines && lines[f.line - 1] && hasInlineIgnore(lines[f.line - 1])) {
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Scan orchestration
// ---------------------------------------------------------------------------

function scanProject(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`not a directory: ${redactSecrets(rootDir)}`);
  }
  const { files, skipped } = collectFiles(absRoot);
  const gitignore = readRootFileNoFollow(absRoot, '.gitignore');
  const ignoreRules = options.noIgnore ? [] : loadIgnoreRules(absRoot);

  // First pass: read files, collect SQL for cross-file RLS coverage.
  const docs = [];
  const sqlTexts = [];
  for (const full of files) {
    const rel = path.relative(absRoot, full).split(path.sep).join('/');
    let text;
    try {
      if (fs.statSync(full).size > MAX_FILE_BYTES) {
        skipped.push({ file: rel, reason: 'too-large' });
        continue;
      }
      text = fs.readFileSync(full, 'utf8');
    } catch {
      skipped.push({ file: rel, reason: 'unreadable' });
      continue;
    }
    if (text.includes('\0')) {
      skipped.push({ file: rel, reason: 'binary' });
      continue;
    }
    docs.push({ rel, text, lines: text.split('\n') });
    if (/\.sql$/i.test(rel)) sqlTexts.push(text);
  }
  skipped.sort((a, b) => a.file.localeCompare(b.file));
  const rlsEnabled = collectRlsEnabled(sqlTexts);
  const droppedTables = collectDroppedTables(sqlTexts);

  const findings = [];
  const sourceLines = new Map();
  for (const { rel, text, lines } of docs) {
    sourceLines.set(rel, lines);
    findings.push(
      ...detectHardcodedSecrets(rel, lines),
      ...detectJwts(rel, lines),
      ...detectServiceRoleExposure(rel, lines, text),
      ...detectRlsIssues(rel, text, rlsEnabled, droppedTables),
      ...detectCorsIssues(rel, lines, text),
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
  // TA-02: suppression is auditable — suppressed findings are returned
  // (redacted) and counted in every format; --no-ignore disables it.
  const kept = [];
  const suppressed = [];
  for (const f of findings) {
    if (!options.noIgnore && isSuppressed(f, ignoreRules, sourceLines)) {
      suppressed.push(sanitizeFinding(f));
    } else {
      kept.push(sanitizeFinding(f));
    }
  }
  return {
    findings: kept,
    filesScanned: docs.length,
    filesSkipped: skipped.length,
    skipped: skipped.map((x) => ({ file: redactSecrets(x.file), reason: x.reason })),
    suppressedCount: suppressed.length,
    suppressed,
  };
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

function skippedSummary(result) {
  const skipped = result.skipped || [];
  if (skipped.length === 0) return 'Files skipped: 0';
  const byReason = {};
  for (const x of skipped) byReason[x.reason] = (byReason[x.reason] || 0) + 1;
  const parts = Object.entries(byReason).sort()
    .map(([r, n]) => `${r} ${n}`).join(', ');
  return `Files skipped: ${skipped.length} (${parts}) — not scanned, `
    + 'so a clean result does not cover them';
}

function suppressedSummary(result) {
  const n = result.suppressedCount || 0;
  return n === 0
    ? 'Suppressed findings: 0'
    : `Suppressed findings: ${n} (via .twinaudit-ignore / inline comment; `
      + 're-run with --no-ignore to see them)';
}

const SKIPPED_LIST_CAP = 20;

function formatText(rootDir, result) {
  const { findings, filesScanned } = result;
  const counts = summarize(findings);
  const lines = [];
  lines.push(`twinaudit v${VERSION} — scan of ${redactSecrets(rootDir)}`);
  lines.push(`Files scanned: ${filesScanned}`);
  lines.push(skippedSummary(result));
  for (const x of (result.skipped || []).slice(0, SKIPPED_LIST_CAP)) {
    lines.push(`  skipped (${x.reason}): ${x.file}`);
  }
  if ((result.skipped || []).length > SKIPPED_LIST_CAP) {
    lines.push(`  … and ${result.skipped.length - SKIPPED_LIST_CAP} more skipped (see --json)`);
  }
  lines.push(suppressedSummary(result));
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
  // TA-19: escape every cell and the root path, not just messages.
  const esc = (v) => String(v).replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|').replace(/`/g, '\\`').replace(/\n/g, ' ');
  const lines = [];
  lines.push(`# twinaudit report — \`${esc(redactSecrets(rootDir))}\``);
  lines.push('');
  lines.push(`- Scanner: twinaudit v${VERSION} (heuristic static scan, local/offline)`);
  lines.push(`- Files scanned: ${filesScanned}`);
  lines.push(`- ${esc(skippedSummary(result))}`);
  for (const x of (result.skipped || []).slice(0, SKIPPED_LIST_CAP)) {
    lines.push(`  - skipped (${esc(x.reason)}): \`${esc(x.file)}\``);
  }
  if ((result.skipped || []).length > SKIPPED_LIST_CAP) {
    lines.push(`  - … and ${result.skipped.length - SKIPPED_LIST_CAP} more skipped (see --json)`);
  }
  lines.push(`- ${esc(suppressedSummary(result))}`);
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
    lines.push(`| ${esc(f.severity)} | ${esc(f.id)} | ${esc(f.file)}:${f.line} | `
      + `${esc(f.message)} | ${esc(f.recommendation)} |`);
  }
  lines.push('');
  lines.push('> Heuristic static scan — verify each finding manually. '
    + 'Not a penetration test or a full manual audit.');
  return lines.join('\n');
}

function formatJson(rootDir, result) {
  return JSON.stringify({
    scanner: `twinaudit v${VERSION}`,
    target: redactSecrets(rootDir),
    filesScanned: result.filesScanned,
    filesSkipped: result.filesSkipped || 0,
    skipped: result.skipped || [],
    suppressedCount: result.suppressedCount || 0,
    suppressedFindings: sortFindings(result.suppressed || []),
    summary: summarize(result.findings),
    findings: sortFindings(result.findings),
  }, null, 2);
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE = 'Usage: twinaudit <project-dir> [--json] '
  + '[--format text|md|json] [--out FILE] [--no-ignore]';

function printHelp() {
  console.log(`twinaudit v${VERSION} — local, offline, read-only security scan
for AI-built apps AND the agent around them (MCP config, agent
permissions, agent hooks, SKILL.md). Nothing is executed or uploaded.

${USAGE}
  twinaudit --help
  twinaudit --version

Options:
  --json              print findings as JSON
  --format FORMAT     text (default), md, or json
  --out FILE          also write the report to FILE (must be outside
                      the scanned directory)
  --no-ignore         ignore .twinaudit-ignore and inline suppressions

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
path:RULE-ID per line), or an inline twinaudit-ignore comment.
Suppressed findings and skipped files are counted in every report.`);
}

/**
 * TA-18: strict argument parsing. Unknown flags, invalid --format
 * values, missing flag values, and conflicting formats are usage
 * errors (exit 2), never silently ignored — a mistyped CI flag must
 * not produce a misleading text report with a clean exit code.
 */
function parseArgs(args) {
  const out = {
    target: null, format: 'text', outFile: null,
    noIgnore: false, help: false, version: false,
  };
  const positional = [];
  let formatSet = null;
  const setFormat = (fmt) => {
    if (formatSet !== null && formatSet !== fmt) {
      throw new Error(`conflicting output formats (${formatSet} vs ${fmt})`);
    }
    formatSet = fmt;
    out.format = fmt;
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      positional.push(...args.slice(i + 1));
      break;
    } else if (a === '--help' || a === '-h') {
      out.help = true;
    } else if (a === '--version' || a === '-v') {
      out.version = true;
    } else if (a === '--json') {
      setFormat('json');
    } else if (a === '--no-ignore') {
      out.noIgnore = true;
    } else if (a === '--format' || a.startsWith('--format=')) {
      let v = a.startsWith('--format=') ? a.slice('--format='.length) : args[++i];
      if (v === undefined || v === '' || v.startsWith('--')) {
        throw new Error('--format requires a value (text, md, or json)');
      }
      v = v.toLowerCase();
      if (v === 'markdown') v = 'md';
      if (!['text', 'md', 'json'].includes(v)) {
        throw new Error(`invalid --format value: ${redactSecrets(v)} (expected text, md, or json)`);
      }
      setFormat(v);
    } else if (a === '--out' || a.startsWith('--out=')) {
      const v = a.startsWith('--out=') ? a.slice('--out='.length) : args[++i];
      if (v === undefined || v === '' || v.startsWith('--')) {
        throw new Error('--out requires a file path');
      }
      if (out.outFile !== null && out.outFile !== v) {
        throw new Error('conflicting --out values');
      }
      out.outFile = v;
    } else if (a.startsWith('-')) {
      throw new Error(`unknown option: ${redactSecrets(a)}`);
    } else {
      positional.push(a);
    }
  }
  if (positional.length > 1) {
    throw new Error(`expected exactly one project directory, got ${positional.length}`);
  }
  out.target = positional[0] || null;
  if (!out.help && !out.version && out.target === null) {
    throw new Error('missing project directory');
  }
  return out;
}

// Resolve symlinks for the existing part of a path (TA-04 guard must
// not be bypassable via a symlinked parent directory).
function realpathLoose(p) {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync(abs);
  } catch {
    const parent = path.dirname(abs);
    if (parent === abs) return abs;
    return path.join(realpathLoose(parent), path.basename(abs));
  }
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv.slice(2));
  } catch (err) {
    console.error(`twinaudit: ${err.message}`);
    console.error(USAGE);
    return 2;
  }
  if (opts.help) {
    printHelp();
    return 0;
  }
  if (opts.version) {
    console.log(`twinaudit v${VERSION}`);
    return 0;
  }
  const target = opts.target;
  const absRoot = path.resolve(target);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    console.error(`twinaudit: not a directory: ${redactSecrets(target)}`);
    return 2;
  }
  // TA-04: --out inside the scanned root would overwrite scanned
  // files (and break the read-only promise). Refuse, write nothing.
  if (opts.outFile) {
    const rootReal = realpathLoose(absRoot);
    const outReal = realpathLoose(opts.outFile);
    if (outReal === rootReal || outReal.startsWith(rootReal + path.sep)) {
      console.error('twinaudit: refusing --out inside the scanned directory '
        + `(${redactSecrets(opts.outFile)}); choose a path outside ${redactSecrets(target)}`);
      return 2;
    }
  }
  let result;
  try {
    result = scanProject(target, { noIgnore: opts.noIgnore });
  } catch (err) {
    console.error(`twinaudit: ${err.message}`);
    return 2;
  }
  let output;
  if (opts.format === 'json') output = formatJson(target, result);
  else if (opts.format === 'md') output = formatMarkdown(target, result);
  else output = formatText(target, result);
  console.log(output);
  if (opts.outFile) {
    try {
      fs.writeFileSync(opts.outFile, output + '\n', 'utf8');
    } catch (err) {
      console.error(`twinaudit: cannot write ${redactSecrets(opts.outFile)}: ${err.message}`);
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
  parseArgs,
  main,
  redactSecrets,
  collectFiles,
  hasInlineIgnore,
  detectHardcodedSecrets,
  detectJwts,
  decodeJwtPayload,
  detectServiceRoleExposure,
  detectRlsIssues,
  collectRlsEnabled,
  collectDroppedTables,
  detectCorsIssues,
  detectDangerousPatterns,
  detectSecretsInLogs,
  detectUnauthenticatedRoutes,
  summarize,
  exitCodeFor,
  formatText,
  formatMarkdown,
  formatJson,
};
