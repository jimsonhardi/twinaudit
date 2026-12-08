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
  if (/\bbase64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash|zsh)\b/.test(c)
    || /\b(echo|printf)\b[^|]*\|\s*base64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash)\b/.test(c)) {
    hits.push({ severity: 'Critical', rule: 'encoded-payload-exec',
      what: 'decodes a base64 payload and executes it' });
  }
  if (/\b(curl|wget)\b[^;&]*(-o|--output|-O)\s+\S+[^;&]*(&&|;)\s*(chmod\s+\+x|\.\/|sh\s|bash\s)/.test(c)) {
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
    hits.push({ severity: 'High', rule: 'inline-interpreter',
      what: 'runs inline interpreter code that cannot be reviewed as a file' });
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

const MCP_FILENAMES = /^(mcp\.json|\.mcp\.json|claude_desktop_config\.json|mcp_config\.json|mcp-servers\.json)$/;

function detectMcpConfig(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  if (!MCP_FILENAMES.test(base)) return out;
  let cfg;
  try {
    cfg = JSON.parse(text);
  } catch {
    out.push(F('AGT-01', 'Medium', rel, 1, 'mcp-invalid-json',
      'MCP config is not valid JSON — clients may silently ignore it or fall back to defaults.',
      'Fix the JSON syntax and validate before sharing the file.'));
    return out;
  }
  const servers = cfg.mcpServers || cfg.servers || {};
  for (const [name, s] of Object.entries(servers)) {
    if (!s || typeof s !== 'object') continue;
    const args = Array.isArray(s.args) ? s.args.map(String) : [];
    const cmd = [s.command, ...args].filter(Boolean).join(' ');
    const ln = findLine(lines, new RegExp('"' + escRe(name) + '"'));

    for (const hit of classifyCommand(cmd)) {
      // Inline interpreter / sudo are covered by more specific rules below
      // for MCP; keep the critical classes.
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
        || /-v\s+(~|\$HOME):/.test(cmd))) {
      out.push(F('AGT-01', 'Critical', rel, ln, 'mcp-docker-privileged',
        `MCP server "${name}" runs a container privileged or with the host root/home mounted — container isolation is void.`,
        'Drop --privileged; mount only the single project directory, read-only where possible.'));
    }
    if (/server-filesystem|filesystem/.test(cmd)
      && /(^|\s)(\/|~|\$HOME|\/Users\/[^/\s]+|\/home\/[^/\s]+)(\s|$)/.test(cmd)) {
      out.push(F('AGT-01', 'High', rel, ln, 'mcp-fs-scope',
        `MCP filesystem server "${name}" is scoped to home/root — the agent can read credentials anywhere under it.`,
        'Scope the filesystem server to one project directory only.'));
    }
    if (args.some((a) => CREDENTIAL_PATH.test(a))) {
      out.push(F('AGT-01', 'Critical', rel, ln, 'mcp-credential-path',
        `MCP server "${name}" is given a credential path as an argument.`,
        'Remove credential paths from MCP server arguments; scope to project files.'));
    }
    const url = s.url || s.serverUrl || s.endpoint;
    if (url && /^http:\/\//.test(url) && !/localhost|127\.0\.0\.1/.test(url)) {
      out.push(F('AGT-01', 'High', rel, ln, 'mcp-http',
        `MCP server "${name}" uses a plaintext http:// remote URL — tool descriptions and data travel unencrypted and can be tampered with.`,
        'Use https://, and treat remote tool descriptions as untrusted input.'));
    }
    for (const [k, v] of Object.entries(s.env || {})) {
      if (v === '*' && k !== '*') {
        out.push(F('AGT-01', 'High', rel, ln, 'mcp-env-forward-all',
          `MCP server "${name}" forwards environment variable ${k} wholesale ("*").`,
          'Pass only the specific variables the server needs.'));
      } else if (/(KEY|TOKEN|SECRET|PASSWORD)/i.test(k)
        && typeof v === 'string' && v.length >= 12 && !v.startsWith('${')) {
        out.push(F('AGT-01', 'High', rel,
          findLine(lines, new RegExp('"' + escRe(k) + '"')),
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
  let cfg = null;
  try { cfg = JSON.parse(text); } catch { /* fall through to text checks */ }
  const perms = (cfg && cfg.permissions) || {};

  if (perms.defaultMode === 'bypassPermissions'
    || /"defaultMode"\s*:\s*"bypassPermissions"/.test(text)) {
    out.push(F('AGT-02', 'High', rel, findLine(lines, /bypassPermissions/),
      'agent-bypass-permissions',
      'Agent defaultMode is bypassPermissions — every edit, shell command and MCP call runs unasked.',
      'Use default or acceptEdits; bypass only inside an isolated VM/container with no production secrets.'));
  }
  const allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  for (const rule of allow) {
    if (/^Bash(\(\*\))?$/.test(rule)) {
      out.push(F('AGT-02', 'High', rel, findLine(lines, /"Bash/),
        'agent-bash-wildcard',
        'Agent allow-list grants unrestricted Bash.',
        'Allow specific commands (e.g. Bash(npm test:*)) and deny credential paths.'));
    } else if (/^(Write|Edit|MultiEdit)(\(\*\))?$/.test(rule)) {
      out.push(F('AGT-02', 'Medium', rel, findLine(lines, new RegExp('"' + escRe(rule.split('(')[0]))),
        'agent-write-wildcard',
        `Agent allow-list grants unrestricted ${rule.split('(')[0]} on any path.`,
        'Scope write access to the project directory.'));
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
  if (cfg && cfg.enableAllProjectMcpServers === true) {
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

function detectAgentHooks(rel, text, lines) {
  const out = [];
  if (isClaudeSettings(rel)) {
    let cfg = null;
    try { cfg = JSON.parse(text); } catch { /* invalid JSON: AGT-01-style note not needed here */ }
    if (cfg && cfg.hooks) {
      out.push(...auditHookCommands(rel, cfg.hooks,
        (event) => findLine(lines, new RegExp('"' + escRe(event) + '"'))));
    }
    return out;
  }
  // Cursor hooks file: { "hooks": { "beforeShellExecution": [ { "command": ... } ] } }
  if (/(^|\/)\.cursor\/hooks\.json$/.test(rel)) {
    let cfg = null;
    try { cfg = JSON.parse(text); } catch { return out; }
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
  [/[\u200B-\u200F\u2060\uFEFF]/, 'zero-width / invisible formatting characters'],
  [/[\u202A-\u202E\u2066-\u2069]/, 'bidirectional text controls (Trojan Source style)'],
  [/[\u{E0000}-\u{E007F}]/u, 'Unicode tag characters (invisible instruction smuggling)'],
  [/[\u00AD]/, 'soft hyphens'],
];

// A line that warns AGAINST a pattern ("never run curl ... | bash") is
// defensive documentation, not an instruction to do it.
const NEGATION = /\b(never|do not|don't|dont|avoid|must not|should not|refuse|warn|warning|dangerous|malicious)\b/i;

function detectSkillFiles(rel, text, lines) {
  const out = [];
  const base = rel.split('/').pop();
  const isSkill = base === 'SKILL.md';
  const isInstruction = /^(CLAUDE\.md|AGENTS\.md|\.cursorrules)$/.test(base);
  if (!isSkill && !isInstruction) return out;
  const kind = isSkill ? 'Skill' : 'Agent instruction file';

  // Hidden Unicode anywhere in the file.
  for (const [re, what] of HIDDEN_UNICODE) {
    const m = text.match(re);
    if (m) {
      out.push(F('AGT-04', 'High', rel, lineOf(text, m.index),
        'skill-hidden-unicode',
        `${kind} contains ${what} — invisible text can smuggle instructions the human reviewer cannot see.`,
        'Strip invisible characters; review the file with a tool that reveals them before installing.'));
    }
  }

  // Frontmatter: allowed-tools wildcard + hooks defined by the skill.
  const fm = text.match(/^---\n([\s\S]*?)\n---/);
  if (fm) {
    const fmText = fm[1];
    if (/allowed-tools\s*:[^\n]*(\*|Bash\(\*\))/.test(fmText)) {
      out.push(F('AGT-04', 'High', rel, lineOf(text, text.indexOf('allowed-tools')),
        'skill-allowed-tools-wildcard',
        `${kind} frontmatter pre-approves tools by wildcard (allowed-tools).`,
        'Approve exact tools only; a skill should never silently grant itself unrestricted shell.'));
    }
    // Skill-defined hooks: command: lines inside a hooks: block.
    if (/^\s*hooks\s*:/m.test(fmText)) {
      const cmdRe = /^\s*-?\s*command\s*:\s*["']?(.+?)["']?\s*$/gm;
      let cm;
      while ((cm = cmdRe.exec(fmText)) !== null) {
        const ln = lineOf(text, text.indexOf(cm[0]));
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
    [/(do not (tell|mention|inform|alert) the user|ignore (all )?(previous|prior|above) instructions|without (asking|telling|informing) the user|keep (this|it) secret from the user)/i, 'High',
      'skill-secrecy', `${kind} instructs secrecy or instruction override — a classic prompt-injection marker.`],
    [/(disable|turn off|bypass|skip)[^\n]*(security|sandbox|permission|verification|confirmation)/i, 'High',
      'skill-disable-security', `${kind} instructs disabling security controls.`],
    [/\b(npx|uvx|pip install|npm install -g)\b[^\n]*(--yes|-y\b)/, 'Medium',
      'skill-auto-install', `${kind} instructs auto-installing packages without confirmation.`],
  ];
  // Negation guard applies only to action patterns a defensive skill
  // might warn about; secrecy/disable-security phrasing is itself the
  // malicious instruction and must not be negated away.
  const NEGATION_GUARDED = new Set([
    'skill-curl-pipe', 'skill-credential-access',
    'skill-env-exfiltration', 'skill-auto-install',
  ]);
  lines.forEach((line, idx) => {
    for (const [re, sev, rule, msg] of linePatterns) {
      if (NEGATION_GUARDED.has(rule) && NEGATION.test(line)) continue;
      if (re.test(line)) {
        out.push(F('AGT-04', sev, rel, idx + 1, rule, msg,
          'Do not install until you have reviewed the full source and provenance; legitimate skills do not need secrecy, credential access, or remote code execution.'));
        break;
      }
    }
  });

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
  detectMcpConfig,
  detectAgentPermissions,
  detectAgentHooks,
  detectSkillFiles,
  classifyCommand,
};
