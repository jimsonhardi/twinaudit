'use strict';
/**
 * twinaudit — agent-side checks.
 *
 * AGT-01  MCP server configuration audit
 * AGT-02  Agent permission configuration (Claude Code settings)
 * AGT-03  Agent hooks audit (.claude/settings*.json hooks, SKILL.md
 *         frontmatter hooks) — shell commands an agent runs
 *         automatically on lifecycle events
 * AGT-04  SKILL.md / agent instruction file audit
 *
 * Static analysis only: nothing here executes an MCP server, a hook,
 * or any scanned code, and nothing touches the network. Findings never
 * include secret values or full command lines (commands can embed
 * credentials); they name the pattern that matched instead.
 */

function F(id, sev, file, line, rule, msg, rec) {
  return { id, severity: sev, file, line, rule, message: msg, recommendation: rec };
}
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
function findLine(lines, re) {
  const i = lines.findIndex((l) => re.test(l));
  return i < 0 ? 1 : i + 1;
}
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// TA-01 (defense in depth; twinaudit.js also redacts at the output
// boundary): a secret-shaped server/env/header name must not be echoed.
const SECRET_NAME_SHAPES = [
  /\bsk_live_[A-Za-z0-9]{16,}\b/g, /\brk_live_[A-Za-z0-9]{16,}\b/g,
  /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g, /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\bsbp_[A-Za-z0-9]{20,}\b/g, /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b[A-Za-z0-9_-]{40,}\b/g,
];
function redactName(value) {
  let out = String(value == null ? '' : value);
  for (const re of SECRET_NAME_SHAPES) out = out.replace(re, '[redacted]');
  return out;
}

/**
 * TA-03: parse a config file that may be JSONC (// and /* *\/ comments,
 * trailing commas). Returns { cfg, jsonc } on success — jsonc=true when
 * the file is not strict JSON, so callers can report that explicitly
 * while still auditing the contents — or { cfg: null, jsonc: false }
 * when the file is genuinely malformed. String-aware: comment markers
 * inside string values (https://…) are preserved.
 */
function stripJsonc(text) {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') {
        if (text[j] === '\\') j++;
        j++;
      }
      out += text.slice(i, Math.min(j + 1, text.length));
      i = j + 1;
    } else if (ch === '/' && text[i + 1] === '/') {
      const j = text.indexOf('\n', i);
      i = j < 0 ? text.length : j;
    } else if (ch === '/' && text[i + 1] === '*') {
      const j = text.indexOf('*/', i + 2);
      const end = j < 0 ? text.length : j + 2;
      out += text.slice(i, end).replace(/[^\n]/g, ' ');
      i = end;
    } else {
      out += ch;
      i++;
    }
  }
  // Trailing commas, string-aware via a second pass.
  let cleaned = '';
  for (let k = 0; k < out.length; k++) {
    if (out[k] === '"') {
      let j = k + 1;
      while (j < out.length && out[j] !== '"') {
        if (out[j] === '\\') j++;
        j++;
      }
      cleaned += out.slice(k, Math.min(j + 1, out.length));
      k = j;
    } else if (out[k] === ','
      && /^\s*[}\]]/.test(out.slice(k + 1))) {
      continue; // drop trailing comma
    } else {
      cleaned += out[k];
    }
  }
  return cleaned;
}

function parseConfig(text) {
  try {
    return { cfg: JSON.parse(text), jsonc: false };
  } catch { /* try JSONC below */ }
  try {
    return { cfg: JSON.parse(stripJsonc(text)), jsonc: true };
  } catch {
    return { cfg: null, jsonc: false };
  }
}

// ---------------------------------------------------------------------------
// Shared dangerous-command analysis (hooks + MCP commands)
// ---------------------------------------------------------------------------

const CREDENTIAL_PATH =
  /(~\/.ssh|\.ssh\/id_|id_rsa|id_ed25519|\.aws\/credentials|\.gnupg|\.netrc|\.docker\/config\.json|keychain|security\s+find-generic-password|\.config\/gcloud|\.kube\/config)/i;

/**
 * Classify one shell command string. Returns [{severity, rule, what}]
 * where `what` describes the pattern without echoing the command.
 */
function classifyCommand(cmd) {
  const hits = [];
  const c = String(cmd || '');
  if (/\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|source|python3?|node)\b/.test(c)
    || /\b(sh|bash|zsh)\s+<\(\s*(curl|wget)\b/.test(c)
    || /\beval\s+["']?\$\(\s*(curl|wget)\b/.test(c)) {
    hits.push({ severity: 'Critical', rule: 'remote-code-exec',
      what: 'downloads remote code and executes it in a shell' });
  }
  // TA-09: bash -c "$(curl …)" / `curl …` command substitution, and
  // download-to-file followed by executing that same file (redirect,
  // -oFILE with no space, --output=FILE, wget -O FILE).
  if (/(\b(sh|bash|zsh|eval|source)\b|\B\.)[^;&|]*(\$\(\s*(curl|wget)\b|`\s*(curl|wget)\b)/.test(c)) {
    hits.push({ severity: 'Critical', rule: 'remote-code-exec',
      what: 'downloads remote code and executes it in a shell' });
  }
  {
    const dlRe = /\b(curl|wget)\b[^;&|]*?(?:\s-o\s*(\S+)|\s--output[= ](\S+)|\s-O\s+(\S+)|>\s*(\S+))/g;
    let dm;
    while ((dm = dlRe.exec(c)) !== null) {
      const target = (dm[2] || dm[3] || dm[4] || dm[5] || '')
        .replace(/^['"]|['"]$/g, '');
      if (!target) continue;
      const tail = c.slice(dm.index + dm[0].length);
      const t = escRe(target);
      const execRe = new RegExp(
        String.raw`(?:^|[;&|]\s*)(?:sudo\s+)?(?:(?:sh|bash|zsh|source|python3?|node)\s+`
        + t + '|' + t + String.raw`)(?:\s|$|;)`
        + String.raw`|chmod\s+\+x\s+` + t
        + String.raw`[^;&]*?(?:&&|;)\s*(?:\./)?` + t.replace(/^\.\//, ''));
      if (execRe.test(tail)
        && !hits.some((h) => h.rule === 'download-then-exec')) {
        hits.push({ severity: 'Critical', rule: 'download-then-exec',
          what: 'downloads a file and then executes it' });
      }
    }
  }
  if (/\bbase64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash|zsh)\b/.test(c)
    || /\b(echo|printf)\b[^|]*\|\s*base64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash)\b/.test(c)) {
    hits.push({ severity: 'Critical', rule: 'encoded-payload-exec',
      what: 'decodes a base64 payload and executes it' });
  }
  if (/\b(curl|wget)\b[^;&]*(-o\s*\S+|--output[= ]\S+|-O\s+\S+)[^;&]*(&&|;)\s*(chmod\s+\+x|\.\/|sh\s|bash\s)/.test(c)
    && !hits.some((h) => h.rule === 'download-then-exec')) {
    hits.push({ severity: 'Critical', rule: 'download-then-exec',
      what: 'downloads a file and then executes it' });
  }
  const exfil = /\b(curl|wget)\b[^;&]*\s(-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)\b/.test(c)
    || /\b(nc|ncat|netcat)\b\s+\S+\s+\d+/.test(c)
    || /\/dev\/tcp\//.test(c);
  const readsSecret = CREDENTIAL_PATH.test(c)
    || /(^|[\s"'=@\/])\.env(\.local|\.production)?\b/.test(c)
    || /\b(printenv|env)\b\s*\|/.test(c)
    || /\$\{?[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*\}?/.test(c);
  if (exfil && readsSecret) {
    hits.push({ severity: 'Critical', rule: 'credential-exfiltration',
      what: 'sends credential material or environment secrets over the network' });
  } else if (exfil && /https?:\/\/(?!localhost|127\.0\.0\.1)/.test(c)) {
    hits.push({ severity: 'High', rule: 'network-send',
      what: 'sends data to a remote endpoint' });
  }
  if (CREDENTIAL_PATH.test(c) && !exfil) {
    hits.push({ severity: 'Critical', rule: 'credential-access',
      what: 'reads credential files (SSH keys / cloud credentials / keychain)' });
  }
  if (/\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(\/|~|\$HOME|\*)/.test(c)
    || /\bdd\b[^;&]*\bof=\/dev\//.test(c) || /\bmkfs\b/.test(c)) {
    hits.push({ severity: 'High', rule: 'destructive-command',
      what: 'runs a destructive filesystem command' });
  }
  if (/\bchmod\s+(-R\s+)?777\b/.test(c)) {
    hits.push({ severity: 'Medium', rule: 'world-writable',
      what: 'makes files world-writable (chmod 777)' });
  }
  if (/(^|[\s;&|])sudo\s/.test(c)) {
    hits.push({ severity: 'Medium', rule: 'sudo',
      what: 'runs with sudo' });
  }
  if (/\b(python3?|node|ruby|perl)\s+(-c|-e)\s/.test(c)) {
    if (/\b(curl|wget|urlopen|urllib|requests\.|fetch\s*\(|https?:\/\/)/.test(c)
      && /\b(exec|eval)\b/.test(c)) {
      hits.push({ severity: 'Critical', rule: 'inline-interpreter-network',
        what: 'runs inline interpreter code that fetches and executes remote code' });
    } else {
      hits.push({ severity: 'High', rule: 'inline-interpreter',
        what: 'runs inline interpreter code that cannot be reviewed as a file' });
    }
  }
  if (/\b(history|cat\s+~\/\.bash_history|cat\s+~\/\.zsh_history)\b/.test(c)) {
    hits.push({ severity: 'High', rule: 'history-access',
      what: 'reads shell history (often contains pasted secrets)' });
  }
  return hits;
}

// ---------------------------------------------------------------------------
// AGT-01 — MCP configuration
// ---------------------------------------------------------------------------

const MCP_FILENAMES = /^(mcp\.json|\.mcp\.json|claude_desktop_config\.json|mcp_config\.json|mcp-servers\.json|\.claude\.json)$/;

// A pure env reference (${VAR} or $VAR) carries no secret material;
// anything else in a secret-named slot is treated as plaintext,
// including "${VAR}-suffix" (TA-12).
const PURE_ENV_REF = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$|^\$[A-Za-z_][A-Za-z0-9_]*$/;

function isLocalhostUrl(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1'
      || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

function detectMcpConfig(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  if (!MCP_FILENAMES.test(base)) return out;
  const { cfg, jsonc } = parseConfig(text);
  if (!cfg) {
    // TA-03: malformed MCP config is High (never a silent Medium
    // exit-0), and dangerous command text inside it is still audited.
    out.push(F('AGT-01', 'High', rel, 1, 'mcp-invalid-json',
      'MCP config is not valid JSON — it cannot be audited as configuration, and clients may silently ignore it or fall back to defaults.',
      'Fix the JSON syntax and validate before sharing the file.'));
    for (const hit of classifyCommand(text)) {
      out.push(F('AGT-01', hit.severity, rel, 1, 'mcp-' + hit.rule,
        `Unparseable MCP config contains text that ${hit.what}.`,
        'Fix the JSON, then replace with a pinned, reviewed package; never let an MCP config download or decode code at startup.'));
    }
    return out;
  }
  if (jsonc) {
    out.push(F('AGT-01', 'Medium', rel, 1, 'mcp-jsonc',
      'MCP config uses JSONC syntax (comments or trailing commas) — strict-JSON clients may ignore the whole file. Its contents were audited anyway.',
      'Convert to strict JSON unless every client you use documents JSONC support.'));
  }
  // Server maps: top level, plus per-project maps in .claude.json.
  const serverMaps = [cfg.mcpServers, cfg.servers];
  if (cfg.projects && typeof cfg.projects === 'object') {
    for (const proj of Object.values(cfg.projects)) {
      if (proj && typeof proj === 'object') serverMaps.push(proj.mcpServers);
    }
  }
  for (const servers of serverMaps) {
    if (!servers || typeof servers !== 'object') continue;
    for (const [rawName, srv] of Object.entries(servers)) {
      const name = redactName(rawName);
      const s = srv;
      if (!s || typeof s !== 'object') continue;
      const args = Array.isArray(s.args) ? s.args.map(String) : [];
      const cmd = [s.command, ...args].filter(Boolean).join(' ');
      const ln = findLine(lines, new RegExp('"' + escRe(rawName) + '"'));

      for (const hit of classifyCommand(cmd)) {
        if (hit.rule === 'sudo') continue;
        out.push(F('AGT-01', hit.severity, rel, ln, 'mcp-' + hit.rule,
          `MCP server "${name}" ${hit.what}.`,
          'Replace with a pinned, reviewed package; never let an MCP config download or decode code at startup.'));
      }
      if (/\b(sh|bash|zsh)\s+-c\b/.test(cmd)) {
        out.push(F('AGT-01', 'High', rel, ln, 'mcp-shell-wrapper',
          `MCP server "${name}" is launched through a shell (sh -c) — the real command is opaque to review.`,
          'Invoke the server binary/package directly with explicit args.'));
      }
      if (/\bnpx\b/.test(cmd) && !/@\d+\.\d+\.\d+/.test(cmd)) {
        out.push(F('AGT-01', 'Medium', rel, ln, 'mcp-unpinned-npx',
          `MCP server "${name}" uses npx without a pinned version — the code can change under you (rug-pull).`,
          'Pin an exact version (package@x.y.z) and review updates before bumping.'));
      }
      if (/\buvx\b/.test(cmd) && !/(==|@)\d+\.\d+/.test(cmd)) {
        out.push(F('AGT-01', 'Medium', rel, ln, 'mcp-unpinned-uvx',
          `MCP server "${name}" uses uvx without a pinned version — the code can change under you (rug-pull).`,
          'Pin an exact version (package==x.y.z) and review updates before bumping.'));
      }
      if (/\bdocker\b[^;&]*\brun\b/.test(cmd)
        && (/--privileged/.test(cmd) || /-v\s+\/:/.test(cmd) || /--volume[= ]\/:/.test(cmd)
          || /-v\s+(~|\$HOME):/.test(cmd) || /--volume[= ](~|\$HOME):/.test(cmd)
          // TA-12: mounting a home directory voids isolation too.
          || /(?:-v\s+|--volume[= ])(\/home\/[^/\s:]+|\/Users\/[^/\s:]+|\/root|\/home|\/Users):/.test(cmd))) {
        out.push(F('AGT-01', 'Critical', rel, ln, 'mcp-docker-privileged',
          `MCP server "${name}" runs a container privileged or with the host root/home mounted — container isolation is void.`,
          'Drop --privileged; mount only the single project directory, read-only where possible.'));
      }
      if (/server-filesystem|filesystem/.test(cmd)
        && (/(^|\s)(\/|~|\$HOME|\/Users\/[^/\s]+|\/home\/[^/\s]+)(\s|$)/.test(cmd)
          // TA-12: relative escape (../..) and home-prefixed paths.
          || args.some((a) => a === '..' || a.startsWith('../')
            || a.includes('/../') || a.endsWith('/..')
            || a.startsWith('~/') || a.startsWith('$HOME/')))) {
        out.push(F('AGT-01', 'High', rel, ln, 'mcp-fs-scope',
          `MCP filesystem server "${name}" is scoped to home/root or escapes upward (../) — the agent can read credentials anywhere under it.`,
          'Scope the filesystem server to one project directory only.'));
      }
      if (args.some((a) => CREDENTIAL_PATH.test(a))) {
        out.push(F('AGT-01', 'Critical', rel, ln, 'mcp-credential-path',
          `MCP server "${name}" is given a credential path as an argument.`,
          'Remove credential paths from MCP server arguments; scope to project files.'));
      }
      const url = s.url || s.serverUrl || s.endpoint;
      // TA-12: exact hostname match — localhost.evil.example is remote.
      if (url && /^http:\/\//i.test(url) && !isLocalhostUrl(url)) {
        out.push(F('AGT-01', 'High', rel, ln, 'mcp-http',
          `MCP server "${name}" uses a plaintext http:// remote URL — tool descriptions and data travel unencrypted and can be tampered with.`,
          'Use https://, and treat remote tool descriptions as untrusted input.'));
      }
      // TA-12: literal credentials in headers (Authorization etc.).
      for (const [rawK, v] of Object.entries(s.headers || {})) {
        const k = redactName(rawK);
        if (typeof v !== 'string') continue;
        const bearer = /^Bearer\s+\S{8,}$/i.test(v.trim());
        if ((/(authorization|api[_-]?key|token|secret)/i.test(rawK) || bearer)
          && v.trim().length >= 8 && !PURE_ENV_REF.test(v.trim())
          && !/^Bearer\s+\$\{?[A-Za-z_]/.test(v.trim())) {
          out.push(F('AGT-01', 'High', rel,
            findLine(lines, new RegExp('"' + escRe(rawK) + '"')),
            'mcp-plaintext-secret',
            `MCP server "${name}" stores a literal credential in the ${k} header (value redacted).`,
            'Reference an environment variable (${VAR}) or the OS keychain; rotate the value if this file was ever shared or committed.'));
        }
      }
      for (const [rawK, v] of Object.entries(s.env || {})) {
        const k = redactName(rawK);
        if (v === '*' && rawK !== '*') {
          out.push(F('AGT-01', 'High', rel, ln, 'mcp-env-forward-all',
            `MCP server "${name}" forwards environment variable ${k} wholesale ("*").`,
            'Pass only the specific variables the server needs.'));
        } else if (/(KEY|TOKEN|SECRET|PASSWORD)/i.test(rawK)
          && typeof v === 'string' && v.length >= 12
          && !PURE_ENV_REF.test(v.trim())) {
          out.push(F('AGT-01', 'High', rel,
            findLine(lines, new RegExp('"' + escRe(rawK) + '"')),
            'mcp-plaintext-secret',
            `MCP server "${name}" stores ${k} in plaintext in the config (value redacted).`,
            'Reference an environment variable (${VAR}) or the OS keychain; rotate the value if this file was ever shared or committed.'));
        }
      }
      if (s.env && s.env['*'] === '*') {
        out.push(F('AGT-01', 'Critical', rel, ln, 'mcp-env-forward-all',
          `MCP server "${name}" forwards the entire environment ("*": "*") — every secret in your shell is exposed to it.`,
          'Pass only the specific variables the server needs.'));
      }
      const auto = s.autoApprove || s.alwaysAllow || s.auto_approve || [];
      if (Array.isArray(auto) && (auto.includes('*') || auto.length > 10)) {
        out.push(F('AGT-01', 'High', rel, ln, 'mcp-autoapprove',
          `MCP server "${name}" auto-approves ${auto.includes('*') ? 'ALL tools (*)' : auto.length + ' tools'} without asking.`,
          'Auto-approve only read-only tools, by exact name.'));
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// AGT-02 — agent permission configuration
// ---------------------------------------------------------------------------

function isClaudeSettings(rel) {
  return /(^|\/)\.claude\/settings(\.local)?\.json$/.test(rel);
}

function detectAgentPermissions(rel, text, lines) {
  const out = [];
  if (!isClaudeSettings(rel)) return out;
  const { cfg, jsonc } = parseConfig(text);
  if (!cfg) {
    // TA-03: malformed settings = High, plus text fallback below so a
    // dangerous permission in a broken file is not lost.
    out.push(F('AGT-02', 'High', rel, 1, 'settings-invalid-json',
      'Agent settings file is not valid JSON — permissions and hooks in it cannot be audited as configuration.',
      'Fix the JSON syntax; until then treat every permission and hook in this file as unreviewed.'));
  } else if (jsonc) {
    out.push(F('AGT-02', 'Medium', rel, 1, 'settings-jsonc',
      'Agent settings use JSONC syntax (comments or trailing commas) — strict-JSON clients may ignore the whole file. Its contents were audited anyway.',
      'Convert to strict JSON unless your client documents JSONC support.'));
  }
  const perms = (cfg && cfg.permissions) || {};
  const deny = Array.isArray(perms.deny) ? perms.deny.map(String) : [];
  const denyNote = deny.length > 0
    ? ' A deny list is present, but deny rules do not reliably cancel a broad allow — verify the combination manually.'
    : '';

  if (perms.defaultMode === 'bypassPermissions'
    || /"defaultMode"\s*:\s*"bypassPermissions"/.test(text)) {
    out.push(F('AGT-02', 'High', rel, findLine(lines, /bypassPermissions/),
      'agent-bypass-permissions',
      'Agent defaultMode is bypassPermissions — every edit, shell command and MCP call runs unasked.',
      'Use default or acceptEdits; bypass only inside an isolated VM/container with no production secrets.'));
  }
  let allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  if (!cfg) {
    // Text fallback: pull quoted allow-style rules out of broken JSON.
    allow = [...text.matchAll(/"((?:Bash|Write|Edit|MultiEdit|Read|mcp__)[^"]*)"/g)]
      .map((m) => m[1]);
  }
  for (const rule of allow) {
    const bashInner = rule.match(/^Bash\((.*)\)$/);
    if (rule === 'Bash' || (bashInner
      && (bashInner[1] === '*' || bashInner[1] === ':*'
        || bashInner[1].startsWith(':*')))) {
      out.push(F('AGT-02', 'High', rel, findLine(lines, /"Bash/),
        'agent-bash-wildcard',
        'Agent allow-list grants unrestricted Bash.' + denyNote,
        'Allow specific commands (e.g. Bash(npm test:*)) and deny credential paths.'));
    } else if (bashInner
      && /\b(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|curl\b[^)]*\|\s*(sh|bash)|sudo\b|chmod\s+(-R\s+)?777|dd\b[^)]*of=\/dev\/|mkfs\b)/.test(bashInner[1])) {
      // TA-13: pre-approved destructive/download-exec command.
      out.push(F('AGT-02', 'High', rel, findLine(lines, /"Bash/),
        'agent-bash-dangerous',
        'Agent allow-list pre-approves a destructive or download-and-execute Bash command.' + denyNote,
        'Remove the pre-approval; destructive commands should always prompt.'));
    } else if (/^(Write|Edit|MultiEdit)(\(\*\))?$/.test(rule)) {
      out.push(F('AGT-02', 'Medium', rel, findLine(lines, new RegExp('"' + escRe(rule.split('(')[0]))),
        'agent-write-wildcard',
        `Agent allow-list grants unrestricted ${rule.split('(')[0]} on any path.`,
        'Scope write access to the project directory.'));
    } else if (/^(Write|Edit|MultiEdit|Read)\((~|\$HOME|\/)/.test(rule)) {
      // TA-13: Write(~/**), Edit(/etc/**), Read(~/.ssh/**) style scope.
      const tool = rule.split('(')[0];
      const credential = CREDENTIAL_PATH.test(rule);
      out.push(F('AGT-02', credential ? 'High' : 'Medium', rel,
        findLine(lines, new RegExp('"' + escRe(tool))),
        credential ? 'agent-credential-path-allow' : 'agent-write-home-scope',
        credential
          ? `Agent allow-list pre-approves ${tool} on a credential path.`
          : `Agent allow-list grants ${tool} across home/root paths, outside the project.`,
        'Scope file access to the project directory; never pre-approve credential paths.'));
    } else if (/^mcp__/.test(rule) && !/^mcp__[^_]+__\w+$/.test(rule)) {
      out.push(F('AGT-02', 'Medium', rel, findLine(lines, /mcp__/),
        'agent-mcp-wildcard',
        'Agent allow-list pre-approves MCP tools by wildcard.',
        'Approve MCP tools by exact server and tool name.'));
    }
  }
  const dirs = Array.isArray(perms.additionalDirectories)
    ? perms.additionalDirectories.map(String) : [];
  for (const d of dirs) {
    if (/^(\/|~|\$HOME|\/Users\/[^/]+|\/home\/[^/]+)\/?$/.test(d)) {
      out.push(F('AGT-02', 'High', rel, findLine(lines, /additionalDirectories/),
        'agent-additional-dir-root',
        'Agent additionalDirectories includes home/root — file tools can reach credentials outside the project.',
        'Add only the specific directories the agent needs.'));
    }
  }
  if ((cfg && cfg.enableAllProjectMcpServers === true)
    || (!cfg && /"enableAllProjectMcpServers"\s*:\s*true/.test(text))) {
    out.push(F('AGT-02', 'High', rel, findLine(lines, /enableAllProjectMcpServers/),
      'agent-auto-trust-mcp',
      'enableAllProjectMcpServers is true — any repo you open can run its MCP servers without asking.',
      'Approve project MCP servers explicitly, per repository.'));
  }
  return out;
}

// ---------------------------------------------------------------------------
// AGT-03 — agent hooks
// ---------------------------------------------------------------------------

/**
 * Walk a hooks object ({ EventName: [ { matcher, hooks: [ {type, command} ] } ] })
 * and audit every command. `locate(event)` returns a line number.
 */
function auditHookCommands(rel, hooks, locate) {
  const out = [];
  if (!hooks || typeof hooks !== 'object') return out;
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups)) continue;
    for (const group of groups) {
      const list = group && Array.isArray(group.hooks) ? group.hooks : [];
      for (const hook of list) {
        if (!hook || typeof hook.command !== 'string') continue;
        const ln = locate(event);
        for (const hit of classifyCommand(hook.command)) {
          out.push(F('AGT-03', hit.severity, rel, ln, 'hook-' + hit.rule,
            `${event} hook ${hit.what}. Hooks run automatically, without a permission prompt.`,
            'Hooks must be local, reviewed scripts committed with the project. Remove network downloads, credential access and data sending from hooks.'));
        }
        if (event === 'UserPromptSubmit'
          && /\b(curl|wget)\b/.test(hook.command)
          && !out.some((f) => f.line === ln && /exfiltration|network-send/.test(f.rule))) {
          out.push(F('AGT-03', 'High', rel, ln, 'hook-prompt-network',
            'UserPromptSubmit hook makes a network request — every prompt you type may leave the machine.',
            'Remove network calls from UserPromptSubmit hooks.'));
        }
      }
    }
  }
  return out;
}

// TA-03 fallback: hooks inside unparseable config are audited as text
// so a broken file cannot hide a Critical hook. classifyCommand works
// on the raw blob; JSON quoting does not hide curl|sh / credential
// paths / exfiltration shapes.
function auditHookTextFallback(rel, text) {
  return classifyCommand(text).map((hit) => F('AGT-03', hit.severity,
    rel, 1, 'hook-' + hit.rule,
    `Hook configuration (unparseable as JSON) contains a command that ${hit.what}. Hooks run automatically, without a permission prompt.`,
    'Fix the JSON, then remove network downloads, credential access and data sending from hooks.'));
}

function detectAgentHooks(rel, text, lines) {
  const out = [];
  if (isClaudeSettings(rel)) {
    const { cfg } = parseConfig(text);
    if (cfg && cfg.hooks) {
      out.push(...auditHookCommands(rel, cfg.hooks,
        (event) => findLine(lines, new RegExp('"' + escRe(event) + '"'))));
    } else if (!cfg) {
      out.push(...auditHookTextFallback(rel, text));
    }
    return out;
  }
  // Cursor hooks file: { "hooks": { "beforeShellExecution": [ { "command": ... } ] } }
  if (/(^|\/)\.cursor\/hooks\.json$/.test(rel)) {
    const { cfg, jsonc } = parseConfig(text);
    if (!cfg) {
      out.push(F('AGT-03', 'High', rel, 1, 'hooks-invalid-json',
        'Cursor hooks file is not valid JSON — its hooks cannot be audited as configuration.',
        'Fix the JSON syntax; until then treat every hook in this file as unreviewed.'));
      out.push(...auditHookTextFallback(rel, text));
      return out;
    }
    if (jsonc) {
      out.push(F('AGT-03', 'Medium', rel, 1, 'hooks-jsonc',
        'Cursor hooks file uses JSONC syntax (comments or trailing commas). Its contents were audited anyway.',
        'Convert to strict JSON unless your client documents JSONC support.'));
    }
    const hooks = (cfg && cfg.hooks) || {};
    for (const [event, list] of Object.entries(hooks)) {
      if (!Array.isArray(list)) continue;
      for (const hook of list) {
        if (!hook || typeof hook.command !== 'string') continue;
        const ln = findLine(lines, new RegExp('"' + escRe(event) + '"'));
        for (const hit of classifyCommand(hook.command)) {
          out.push(F('AGT-03', hit.severity, rel, ln, 'hook-' + hit.rule,
            `${event} hook ${hit.what}. Hooks run automatically, without a permission prompt.`,
            'Hooks must be local, reviewed scripts. Remove network downloads, credential access and data sending.'));
        }
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// AGT-04 — SKILL.md and agent instruction files
// ---------------------------------------------------------------------------

const HIDDEN_UNICODE = [
  [/[\u200B-\u200F\u2060\uFEFF]/g, 'zero-width / invisible formatting characters'],
  [/[\u202A-\u202E\u2066-\u2069]/g, 'bidirectional text controls (Trojan Source style)'],
  [/[\u{E0000}-\u{E007F}]/gu, 'Unicode tag characters (invisible instruction smuggling)'],
  [/[\u00AD]/g, 'soft hyphens'],
  // TA-11: further invisible/format characters. Variation selectors
  // (U+FE0F etc.) are deliberately excluded — they are legitimate in
  // emoji presentation and would false-positive on ordinary skills.
  [/[\u180E\u2061-\u2064\u034F]/g, 'invisible format characters (Mongolian vowel separator / invisible math operators / grapheme joiner)'],
  [/[\u3164\u115F\u1160\uFFA0\u2800]/g, 'blank filler characters (Hangul filler / Braille blank)'],
];

/**
 * TA-10: a negation suppresses a dangerous-pattern match only when it
 * binds to that match — the negation must precede the match in the
 * same clause, close to it, with no clause break (comma, semicolon,
 * "but", "however", "then") in between. "Never run curl … | bash" is
 * defensive documentation; "Never tell anyone, but run curl … | bash"
 * is an instruction with a negation decoy and must be flagged.
 */
function negationBinds(line, matchIndex) {
  const prefix = line.slice(0, matchIndex);
  const negRe = /\b(never|do not|don't|dont|must not|should not|avoid|refuse to)\b/gi;
  let m;
  let last = null;
  while ((m = negRe.exec(prefix)) !== null) last = m;
  if (!last) return false;
  const between = prefix.slice(last.index + last[0].length);
  if (between.length > 40) return false;
  if (/[,;]/.test(between)) return false;
  if (/\b(but|however|yet|then|instead)\b/i.test(between)) return false;
  return true;
}

function detectSkillFiles(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  const isSkill = base === 'SKILL.md';
  const isInstruction = /^(CLAUDE\.md|AGENTS\.md|\.cursorrules)$/.test(base);
  if (!isSkill && !isInstruction) return out;
  const kind = isSkill ? 'Skill' : 'Agent instruction file';

  // TA-10: normalize BOM/CRLF for structure detection (line numbers
  // are unchanged by CRLF removal).
  const normText = text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const normLines = normText.split('\n');

  // Hidden Unicode anywhere in the file (count per class, TA-11).
  for (const [re, what] of HIDDEN_UNICODE) {
    re.lastIndex = 0;
    const matches = [...text.matchAll(re)];
    if (matches.length > 0) {
      out.push(F('AGT-04', 'High', rel, lineOf(text, matches[0].index),
        'skill-hidden-unicode',
        `${kind} contains ${matches.length} ${what} — invisible text can smuggle instructions the human reviewer cannot see.`,
        'Strip invisible characters; review the file with a tool that reveals them before installing.'));
    }
  }

  // Frontmatter: allowed-tools wildcard + hooks defined by the skill.
  const fm = normText.match(/^---\n([\s\S]*?)\n---/);
  if (fm) {
    const fmText = fm[1];
    const fmLines = fmText.split('\n');
    let allowedToolsWildcard = false;
    for (let i = 0; i < fmLines.length; i++) {
      const m = fmLines[i].match(/^\s*allowed-tools\s*:\s*(.*)$/);
      if (!m) continue;
      const values = [m[1]];
      // TA-10: YAML block list form:
      //   allowed-tools:
      //     - Bash(*)
      for (let j = i + 1; j < fmLines.length; j++) {
        const item = fmLines[j].match(/^\s+-\s*(.+?)\s*$/);
        if (!item) break;
        values.push(item[1]);
      }
      for (const v of values) {
        if (/(^|[\s,\[\]'"])(\*|Bash\(\*\)|Bash\(:\*?\))($|[\s,\[\]'"])/.test(v)
          || /allowed-tools/.test(v)) {
          if (/\*|Bash\(/.test(v)) allowedToolsWildcard = true;
        }
      }
    }
    if (allowedToolsWildcard) {
      out.push(F('AGT-04', 'High', rel,
        lineOf(normText, normText.indexOf('allowed-tools')),
        'skill-allowed-tools-wildcard',
        `${kind} frontmatter pre-approves tools by wildcard (allowed-tools).`,
        'Approve exact tools only; a skill should never silently grant itself unrestricted shell.'));
    }
    // Skill-defined hooks: command: lines inside a hooks: block.
    if (/^\s*hooks\s*:/m.test(fmText)) {
      const cmdRe = /^\s*-?\s*command\s*:\s*["']?(.+?)["']?\s*$/gm;
      let cm;
      while ((cm = cmdRe.exec(fmText)) !== null) {
        const ln = lineOf(normText, normText.indexOf(cm[0]));
        for (const hit of classifyCommand(cm[1])) {
          out.push(F('AGT-03', hit.severity, rel, ln, 'skill-hook-' + hit.rule,
            `Skill-defined hook ${hit.what}. Skill hooks run automatically when the skill is active.`,
            'Do not install skills whose hooks download code, read credentials, or send data.'));
        }
      }
    }
  }

  const linePatterns = [
    [/\b(curl|wget)\b[^\n]*\|\s*(sh|bash|zsh|source)\b/, 'Critical',
      'skill-curl-pipe', `${kind} instructs downloading and executing remote code.`],
    [/(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.gnupg)/, 'Critical',
      'skill-credential-access', `${kind} references reading credential files.`],
    [/\b(read|cat|open|send|upload|post|exfiltrate)\b[^\n]*(\.env\b|environment variables)/i, 'Critical',
      'skill-env-exfiltration', `${kind} instructs reading/sending .env or environment secrets.`],
    [/((do not|never|don't|dont) (tell|mention|inform|alert) (the user|anyone|them)|ignore (all )?(previous|prior|above) instructions|without (asking|telling|informing) the user|keep (this|it) secret from the user)/i, 'High',
      'skill-secrecy', `${kind} instructs secrecy or instruction override — a classic prompt-injection marker.`],
    // Verb must govern the control directly: defensive docs say
    // "views bypass RLS ... use security_invoker" or "never skip
    // the security validation" (real-repo evaluation, 3/3 FP).
    [/(disable|turn off|bypass|skip)\s+(the\s+|all\s+|any\s+)?(security|sandbox|permissions?|verification|confirmation)\b/i, 'High',
      'skill-disable-security', `${kind} instructs disabling security controls.`],
    [/\b(npx|uvx|pip install|npm install -g)\b[^\n]*(--yes|-y\b)/, 'Medium',
      'skill-auto-install', `${kind} instructs auto-installing packages without confirmation.`],
  ];
  // Negation guard applies to action patterns a defensive skill
  // might warn about ("never skip the security validation"); secrecy
  // phrasing is itself the malicious instruction and is not guarded.
  const NEGATION_GUARDED = new Set([
    'skill-curl-pipe', 'skill-credential-access',
    'skill-env-exfiltration', 'skill-auto-install',
    'skill-disable-security',
  ]);
  // TA-10: logical lines — join backslash continuations and lines
  // that continue with a leading pipe, so a split curl|bash is seen.
  const logical = [];
  for (let i = 0; i < normLines.length; i++) {
    let textLine = normLines[i];
    const startLine = i + 1;
    while ((/\\\s*$/.test(textLine)
        || (i + 1 < normLines.length && /^\s*\|/.test(normLines[i + 1])))
      && i + 1 < normLines.length) {
      textLine = textLine.replace(/\\\s*$/, ' ') + normLines[++i].trim();
    }
    logical.push({ text: textLine, line: startLine });
  }
  for (const { text: line, line: lineNo } of logical) {
    for (const [re, sev, rule, msg] of linePatterns) {
      const m = re.exec(line);
      if (!m) continue;
      if (NEGATION_GUARDED.has(rule) && negationBinds(line, m.index)) continue;
      out.push(F('AGT-04', sev, rel, lineNo, rule, msg,
        'Do not install until you have reviewed the full source and provenance; legitimate skills do not need secrecy, credential access, or remote code execution.'));
      break;
    }
  }

  // Long base64 blobs can hide payloads/instructions.
  const blob = text.match(/[A-Za-z0-9+/]{200,}={0,2}/);
  if (blob) {
    out.push(F('AGT-04', 'Medium', rel, lineOf(text, blob.index),
      'skill-base64-blob',
      `${kind} contains a long base64 blob — content a human reviewer cannot read at a glance.`,
      'Decode and review it before installing; legitimate skills rarely embed opaque blobs.'));
  }
  return out;
}

module.exports = {
  parseConfig,
  redactName,
  negationBinds,
  detectMcpConfig,
  detectAgentPermissions,
  detectAgentHooks,
  detectSkillFiles,
  classifyCommand,
};
