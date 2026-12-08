'use strict';
/**
 * twinaudit — deployment / data-access checks.
 *
 * DEP-01  Firebase rules (Firestore / Storage / Realtime Database)
 * DEP-02  Environment & deployment exposure (public-prefix secrets,
 *         .env not gitignored, public storage buckets,
 *         any-authenticated RLS policies, broad anon grants)
 * DEP-03  GitHub Actions workflow risks (pull_request_target with
 *         untrusted checkout, script injection from event text)
 *
 * Static analysis only. Findings never include secret values.
 */

function F(id, sev, file, line, rule, msg, rec) {
  return { id, severity: sev, file, line, rule, message: msg, recommendation: rec };
}
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
function findLine(lines, re) {
  const i = lines.findIndex((l) => re.test(l));
  return i < 0 ? 1 : i + 1;
}

// ---------------------------------------------------------------------------
// DEP-01 — Firebase
// ---------------------------------------------------------------------------

// Blank // and /* */ comments (offsets/newlines preserved, strings
// kept) so a commented-out rule is not a finding (TA-08).
function stripRuleComments(text) {
  const chars = text.split('');
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'" || ch === '"') {
      i++;
      while (i < text.length && text[i] !== ch) {
        if (text[i] === '\\') i++;
        i++;
      }
      i++;
    } else if (ch === '/' && text[i + 1] === '/') {
      let j = text.indexOf('\n', i);
      if (j < 0) j = text.length;
      for (let k = i; k < j; k++) chars[k] = ' ';
      i = j;
    } else if (ch === '/' && text[i + 1] === '*') {
      let j = text.indexOf('*/', i + 2);
      j = j < 0 ? text.length : j + 2;
      for (let k = i; k < j; k++) if (chars[k] !== '\n') chars[k] = ' ';
      i = j;
    } else i++;
  }
  return chars.join('');
}

function stripOuterParens(expr) {
  let e = expr.trim();
  while (e.startsWith('(') && e.endsWith(')')) {
    let depth = 0;
    let wraps = true;
    for (let i = 0; i < e.length; i++) {
      if (e[i] === '(') depth++;
      else if (e[i] === ')') {
        depth--;
        if (depth === 0 && i < e.length - 1) { wraps = false; break; }
      }
    }
    if (!wraps || depth !== 0) break;
    e = e.slice(1, -1).trim();
  }
  return e;
}

// Split on top-level || (paren depth 0).
function topLevelOr(expr) {
  const parts = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < expr.length; i++) {
    if (expr[i] === '(') depth++;
    else if (expr[i] === ')') depth--;
    if (depth === 0 && expr[i] === '|' && expr[i + 1] === '|') {
      parts.push(cur); cur = ''; i++;
    } else cur += expr[i];
  }
  parts.push(cur);
  return parts.map((x) => stripOuterParens(x));
}

const ANY_AUTH_ATOM =
  /^(request\.auth|request\.auth\.uid|auth|auth\.uid)\s*!=\s*null$/;

function detectFirebaseRules(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  if (/^(firestore|storage)\.rules$/.test(base)) {
    // TA-08: match allow statements over the whole (comment-stripped)
    // text — multiline conditions, (true), true || …, auth.uid != null,
    // and a missing trailing semicolon are all handled.
    const stripped = stripRuleComments(text);
    const allowRe = /allow\s+[\w,\s]+?:\s*if\s+([^;}]+?)\s*(?:;|(?=\})|$)/g;
    let m;
    while ((m = allowRe.exec(stripped)) !== null) {
      const expr = m[1].trim();
      const disjuncts = topLevelOr(expr);
      const ln = lineOf(stripped, m.index);
      if (disjuncts.some((d) => d === 'true')) {
        out.push(F('DEP-01', 'Critical', rel, ln, 'firebase-open',
          'Firebase rule allows anyone (if true) — public read/write with no authentication.',
          'Require request.auth.uid == owner id; deny by default.'));
      } else if (disjuncts.some((d) => ANY_AUTH_ATOM.test(d))) {
        out.push(F('DEP-01', 'High', rel, ln, 'firebase-any-auth',
          'Any signed-in user gets access (anyone can sign up) — no ownership check.',
          'Add an ownership condition, e.g. && request.auth.uid == userId.'));
      }
    }
    const testModeRe = /request\.time\s*<\s*timestamp\.date\(/g;
    let tm;
    while ((tm = testModeRe.exec(stripped)) !== null) {
      out.push(F('DEP-01', 'High', rel, lineOf(stripped, tm.index),
        'firebase-test-mode',
        'Firebase test-mode expiry rule is still present — the database is open until that date, then breaks.',
        'Replace with ownership rules before launch; do not just push the date.'));
    }
  }
  if (base === 'database.rules.json') {
    const openRe = /"\.(read|write)"\s*:\s*(true|"true")/g;
    let m;
    while ((m = openRe.exec(text)) !== null) {
      out.push(F('DEP-01', 'Critical', rel, lineOf(text, m.index),
        'firebase-rtdb-open',
        'Realtime Database rule grants public read/write at some level.',
        'Scope per user, e.g. "$uid === auth.uid".'));
    }
    const anyAuthRe = /"\.(read|write)"\s*:\s*"(auth|auth\.uid)\s*!=\s*null"/g;
    while ((m = anyAuthRe.exec(text)) !== null) {
      out.push(F('DEP-01', 'High', rel, lineOf(text, m.index),
        'firebase-rtdb-any-auth',
        'Realtime Database rule grants access to any signed-in user (anyone can sign up) — no ownership check.',
        'Scope per user, e.g. "$uid === auth.uid".'));
    }
  }
  const isClient = /\.(tsx|jsx)$/.test(rel)
    || /^(components|src\/components|app|src\/app)\//.test(rel);
  if (isClient && !/\/(api)\//.test(rel)
    && /firebase-admin|service_account/.test(text)) {
    out.push(F('DEP-01', 'Critical', rel,
      findLine(lines, /firebase-admin|service_account/),
      'firebase-admin-client',
      'firebase-admin / service account referenced in client code — it bypasses all security rules.',
      'Admin SDK is server-only; rotate the service-account key.'));
  }
  return out;
}

// ---------------------------------------------------------------------------
// DEP-02 — env / deployment exposure
// ---------------------------------------------------------------------------

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)/;
const SECRET_NAME = /(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN|API_KEY)/;

/**
 * TA-16: does .gitignore actually cover this env file? Last matching
 * pattern wins, `!` negations re-expose, and double-star prefixes match at
 * any depth. Deliberately small: basename globs with * and ? only.
 */
function gitignoreCovers(gitignore, base) {
  let covered = false;
  for (const raw of String(gitignore).split('\n')) {
    let line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    let negated = false;
    if (line.startsWith('!')) { negated = true; line = line.slice(1).trim(); }
    line = line.replace(/^\*\*\//, '').replace(/^\//, '').replace(/\/$/, '');
    if (!line || line.includes('/')) continue; // path patterns: not basename rules
    const re = new RegExp('^' + line
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
    if (re.test(base)) covered = !negated;
  }
  return covered;
}

function detectDeployment(rel, text, lines, ctx) {
  const out = [];
  const base = rel.split('/').pop();

  if ((/^\.env(\..+)?$/.test(base) || base === '.envrc')
    && !/example|sample|template/.test(base)) {
    lines.forEach((l, i) => {
      const m = l.match(/^([A-Z0-9_]+)\s*=/);
      // A public-prefixed FIREBASE_API_KEY (e.g.
      // NEXT_PUBLIC_FIREBASE_API_KEY) is public by design (project
      // identifier, no admin privilege) — exact name only, so
      // FIREBASE_API_KEY_BACKUP and similar stay Critical; other
      // secret-named public variables (e.g. a public-prefixed Stripe
      // secret) stay Critical.
      if (m && PUBLIC_PREFIX.test(m[1]) && SECRET_NAME.test(m[1])
        && !/ANON/.test(m[1])
        && !/^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)FIREBASE_API_KEY$/.test(m[1])) {
        out.push(F('DEP-02', 'Critical', rel, i + 1, 'public-env-secret',
          `${m[1]} is browser-exposed by its public prefix AND secret-named — its value ships in the client bundle.`,
          'Remove the public prefix and read it server-only; rotate the value.'));
      }
    });
    if (ctx && ctx.gitignore !== null && ctx.gitignore !== undefined
      && !gitignoreCovers(ctx.gitignore, base)) {
      out.push(F('DEP-02', 'High', rel, 1, 'env-not-ignored',
        `${base} exists but .gitignore does not ignore .env files — one "git add ." commits your secrets.`,
        'Add .env* (except .env.example) to .gitignore and check git history for past commits.'));
    }
  }

  // Public-prefix secret names referenced in code (not just .env files).
  if (/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(rel)) {
    lines.forEach((l, i) => {
      const m = l.match(/\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)([A-Z0-9_]+)\b/);
      if (m && SECRET_NAME.test(m[2]) && !/ANON/.test(m[2])
        && m[2] !== 'FIREBASE_API_KEY') {
        out.push(F('DEP-02', 'Critical', rel, i + 1, 'public-env-secret-code',
          `${m[1]}${m[2]} is referenced in code — public-prefix variables are inlined into the browser bundle.`,
          'Rename without the public prefix and read it only in server code; rotate the value.'));
      }
    });
  }

  if (/\.sql$/i.test(rel)) {
    const sql = text
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .split('\n').map((l) => l.replace(/--.*$/, '')).join('\n');
    if (/insert\s+into\s+storage\.buckets[^;]*,\s*true\s*\)/i.test(sql)
      || /storage\.buckets[\s\S]{0,200}public\s*[:=]\s*true/i.test(sql)) {
      out.push(F('DEP-02', 'Medium', rel, findLine(lines, /storage\.buckets/),
        'public-bucket',
        'Supabase storage bucket created public — verify its objects are meant to be world-readable.',
        'Use a private bucket with signed URLs unless these are truly public assets.'));
    }
    const stmts = sql.match(/CREATE\s+POLICY[\s\S]*?(?:;|$)/gi) || [];
    for (const stmt of stmts) {
      if (/auth\.role\(\)\s*=\s*'authenticated'/i.test(stmt)
        && !/auth\.uid\(\)/.test(stmt)) {
        out.push(F('DEP-02', 'High', rel, lineOf(sql, sql.indexOf(stmt)),
          'rls-any-authenticated',
          "RLS policy only checks signed-in (auth.role() = 'authenticated') with no owner check — any account can access all rows.",
          'Add an ownership condition, e.g. auth.uid() = user_id.'));
      }
    }
    // Blank string literals (length-preserving) so a GRANT quoted
    // inside a string is not a finding; comments are already gone.
    // The role may be quoted: TO "anon" is the same role as TO anon.
    const sqlNoStrings = sql.replace(/'(?:[^']|'')*'/g,
      (m0) => m0.replace(/[^\n]/g, ' '));
    const grants = sqlNoStrings.match(
      /GRANT\s+[^;]*\bTO\s+"?anon"?\b[^;]*;/gi) || [];
    for (const g of grants) {
      if (/\b(ALL|INSERT|UPDATE|DELETE)\b/i.test(g)) {
        out.push(F('DEP-02', 'High', rel, lineOf(sqlNoStrings, sqlNoStrings.indexOf(g)),
          'grant-anon-write',
          'Broad write grant to the anon role — unauthenticated visitors can modify data.',
          'Grant anon only the minimum (usually SELECT on truly public tables) and rely on RLS policies.'));
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// DEP-03 — GitHub Actions
// ---------------------------------------------------------------------------

function detectWorkflows(rel, text, lines) {
  const out = [];
  if (!/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(rel)) return out;
  const prTarget = /pull_request_target/.test(text);
  if (prTarget && /actions\/checkout/.test(text)
    && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head/.test(text)) {
    out.push(F('DEP-03', 'Critical', rel,
      findLine(lines, /pull_request_target/),
      'gha-pr-target-checkout',
      'Workflow uses pull_request_target and checks out the PR head — untrusted fork code runs with repository secrets.',
      'Never check out PR head code in pull_request_target; use pull_request, or split into a two-workflow pattern.'));
  }
  // Script injection: untrusted event text interpolated into run:
  // TA-17: also inside a multiline block scalar (run: | / run: >),
  // where following indented lines are part of the script.
  const injectExpr =
    /\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion)\.(title|body)/;
  let runBlockIndent = null;
  lines.forEach((l, i) => {
    const runInline = l.match(/^(\s*)-?\s*run:\s*(.*)$/);
    if (runInline) {
      const rest = runInline[2].trim();
      if (rest === '|' || rest === '>' || rest === '|-' || rest === '>-' || rest === '|+') {
        runBlockIndent = runInline[1].length;
      } else {
        runBlockIndent = null;
        if (injectExpr.test(l)) {
          out.push(F('DEP-03', 'High', rel, i + 1, 'gha-script-injection',
            'Untrusted event text (issue/PR title or body) is interpolated directly into a run: script — command injection via a crafted title.',
            'Pass the value through an env: variable and reference it quoted in the script.'));
        }
      }
      return;
    }
    if (runBlockIndent !== null) {
      const indent = l.match(/^\s*/)[0].length;
      if (l.trim() === '') return;
      if (indent <= runBlockIndent) { runBlockIndent = null; return; }
      if (injectExpr.test(l)) {
        out.push(F('DEP-03', 'High', rel, i + 1, 'gha-script-injection',
          'Untrusted event text (issue/PR title or body) is interpolated directly into a run: script — command injection via a crafted title.',
          'Pass the value through an env: variable and reference it quoted in the script.'));
      }
    }
  });
  if (/permissions:\s*write-all/.test(text)) {
    out.push(F('DEP-03', 'Medium', rel, findLine(lines, /write-all/),
      'gha-write-all',
      'Workflow grants permissions: write-all to the GITHUB_TOKEN.',
      'Grant the minimum permissions per job.'));
  } else {
    // TA-17: broad write scopes in a permissions block. A single
    // contents: write can be legitimate; id-token: write combined
    // with other writes, or 3+ write scopes, is the risky shape.
    const writeScopes = [...text.matchAll(/^\s+([a-z-]+):\s*write\s*$/gm)]
      .map((m) => m[1]);
    const uniqWrites = [...new Set(writeScopes)];
    if ((uniqWrites.includes('id-token') && uniqWrites.length >= 2)
      || uniqWrites.length >= 3) {
      out.push(F('DEP-03', 'Medium', rel, findLine(lines, /permissions:/),
        'gha-broad-write-permissions',
        `Workflow grants broad GITHUB_TOKEN write permissions (${uniqWrites.join(', ')}).`,
        'Grant the minimum permissions per job; id-token: write should stand alone where possible.'));
    }
  }
  // TA-17: actions pinned to a branch (or unpinned) can change under
  // you. Version tags (@v4) are not flagged — too common to gate on.
  lines.forEach((l, i) => {
    const m = l.match(/^\s*-?\s*uses:\s*([^\s#]+)/);
    if (!m) return;
    const ref = m[1];
    if (ref.startsWith('./') || ref.startsWith('docker://')) return;
    const at = ref.lastIndexOf('@');
    const version = at >= 0 ? ref.slice(at + 1) : '';
    if (at < 0 || /^(main|master|HEAD|develop|dev|latest)$/i.test(version)) {
      out.push(F('DEP-03', 'Medium', rel, i + 1, 'gha-unpinned-action',
        'Workflow uses a third-party action pinned to a branch or not pinned at all — its code can change under you (rug-pull).',
        'Pin actions to a full commit SHA (or at least a release tag) and review updates.'));
    }
  });
  return out;
}

module.exports = { detectFirebaseRules, detectDeployment, detectWorkflows, gitignoreCovers };
