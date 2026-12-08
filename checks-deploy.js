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

function detectFirebaseRules(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  if (/^(firestore|storage)\.rules$/.test(base)) {
    lines.forEach((l, i) => {
      if (/allow\s+[\w,\s]+:\s*if\s+true\s*;/.test(l)) {
        out.push(F('DEP-01', 'Critical', rel, i + 1, 'firebase-open',
          'Firebase rule allows anyone (if true) — public read/write with no authentication.',
          'Require request.auth.uid == owner id; deny by default.'));
      } else if (/allow\s+[\w,\s]+:\s*if\s+request\.auth\s*!=\s*null\s*;/.test(l)) {
        out.push(F('DEP-01', 'High', rel, i + 1, 'firebase-any-auth',
          'Any signed-in user gets access (anyone can sign up) — no ownership check.',
          'Add an ownership condition, e.g. && request.auth.uid == userId.'));
      } else if (/request\.time\s*<\s*timestamp\.date\(/.test(l)) {
        out.push(F('DEP-01', 'High', rel, i + 1, 'firebase-test-mode',
          'Firebase test-mode expiry rule is still present — the database is open until that date, then breaks.',
          'Replace with ownership rules before launch; do not just push the date.'));
      }
    });
  }
  if (base === 'database.rules.json'
    && /"\.(read|write)"\s*:\s*(true|"true")/.test(text)) {
    out.push(F('DEP-01', 'Critical', rel, findLine(lines, /"\.(read|write)"/),
      'firebase-rtdb-open',
      'Realtime Database rule grants public read/write at some level.',
      'Scope per user, e.g. "$uid === auth.uid".'));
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

function detectDeployment(rel, text, lines, ctx) {
  const out = [];
  const base = rel.split('/').pop();

  if (/^\.env(\..+)?$/.test(base) && !/example|sample|template/.test(base)) {
    lines.forEach((l, i) => {
      const m = l.match(/^([A-Z0-9_]+)\s*=/);
      if (m && PUBLIC_PREFIX.test(m[1]) && SECRET_NAME.test(m[1])
        && !/ANON/.test(m[1])) {
        out.push(F('DEP-02', 'Critical', rel, i + 1, 'public-env-secret',
          `${m[1]} is browser-exposed by its public prefix AND secret-named — its value ships in the client bundle.`,
          'Remove the public prefix and read it server-only; rotate the value.'));
      }
    });
    if (ctx && ctx.gitignore !== null && ctx.gitignore !== undefined
      && !/(^|\n)\s*\.env(\*|\.local|\.production)?\s*(\n|$)/.test(ctx.gitignore)) {
      out.push(F('DEP-02', 'High', rel, 1, 'env-not-ignored',
        `${base} exists but .gitignore does not ignore .env files — one "git add ." commits your secrets.`,
        'Add .env* (except .env.example) to .gitignore and check git history for past commits.'));
    }
  }

  // Public-prefix secret names referenced in code (not just .env files).
  if (/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(rel)) {
    lines.forEach((l, i) => {
      const m = l.match(/\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)([A-Z0-9_]+)\b/);
      if (m && SECRET_NAME.test(m[2]) && !/ANON/.test(m[2])) {
        out.push(F('DEP-02', 'Critical', rel, i + 1, 'public-env-secret-code',
          `${m[1]}${m[2]} is referenced in code — public-prefix variables are inlined into the browser bundle.`,
          'Rename without the public prefix and read it only in server code; rotate the value.'));
      }
    });
  }

  if (/\.sql$/i.test(rel)) {
    if (/insert\s+into\s+storage\.buckets[^;]*,\s*true\s*\)/i.test(text)
      || /storage\.buckets[\s\S]{0,200}public\s*[:=]\s*true/i.test(text)) {
      out.push(F('DEP-02', 'Medium', rel, findLine(lines, /storage\.buckets/),
        'public-bucket',
        'Supabase storage bucket created public — verify its objects are meant to be world-readable.',
        'Use a private bucket with signed URLs unless these are truly public assets.'));
    }
    const stmts = text.match(/CREATE\s+POLICY[\s\S]*?;/gi) || [];
    for (const stmt of stmts) {
      if (/auth\.role\(\)\s*=\s*'authenticated'/i.test(stmt)
        && !/auth\.uid\(\)/.test(stmt)) {
        out.push(F('DEP-02', 'High', rel, lineOf(text, text.indexOf(stmt)),
          'rls-any-authenticated',
          "RLS policy only checks signed-in (auth.role() = 'authenticated') with no owner check — any account can access all rows.",
          'Add an ownership condition, e.g. auth.uid() = user_id.'));
      }
    }
    const grants = text.match(/GRANT\s+[^;]*\bTO\s+anon\b[^;]*;/gi) || [];
    for (const g of grants) {
      if (/\b(ALL|INSERT|UPDATE|DELETE)\b/i.test(g)) {
        out.push(F('DEP-02', 'High', rel, lineOf(text, text.indexOf(g)),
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
  const injectRe = /run:\s*[^\n]*\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion)\.(title|body)/;
  lines.forEach((l, i) => {
    if (injectRe.test(l)) {
      out.push(F('DEP-03', 'High', rel, i + 1, 'gha-script-injection',
        'Untrusted event text (issue/PR title or body) is interpolated directly into a run: script — command injection via a crafted title.',
        'Pass the value through an env: variable and reference it quoted in the script.'));
    }
  });
  if (/permissions:\s*write-all/.test(text)) {
    out.push(F('DEP-03', 'Medium', rel, findLine(lines, /write-all/),
      'gha-write-all',
      'Workflow grants permissions: write-all to the GITHUB_TOKEN.',
      'Grant the minimum permissions per job.'));
  }
  return out;
}

module.exports = { detectFirebaseRules, detectDeployment, detectWorkflows };
