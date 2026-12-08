# twinaudit v0.2.0

**One local, offline, read-only scan for the two surfaces an AI-built
project exposes: the app, and the agent around it.**

You built the app with an AI. You also gave that AI an MCP config, a
set of skills, permission settings, and hooks that run shell commands
automatically. Most scanners audit one of those surfaces. twinaudit
audits both, in one pass, on your machine:

- **Nothing is executed.** MCP servers are never started, hooks are
  never run, scanned code is only read as text.
- **Nothing is uploaded.** No account, no API key, no telemetry.
- **No dependencies.** Pure Node.js standard library — the whole
  scanner is three dependency-free files you can read before you
  trust it: 2,406 lines in v0.2.0 (`twinaudit.js` 1,302,
  `checks-agent.js` 748, `checks-deploy.js` 356), up from 1,334 lines
  in v0.1.0.
- **Redaction, with limits stated.** Findings redact secret values that match known patterns (provider prefixes, JWTs, long high-entropy literals) in messages, file paths, and server/env names, in text, JSON, and Markdown output. This is covered by tests that also check 4-6 character fragments. Short or unusual secrets without a recognizable prefix may not be recognized, so review a report before sharing it publicly.

You do not have to take the offline claim on faith. The scanner is three files; list every import with `grep -nE "require\(" twinaudit.js checks-agent.js checks-deploy.js` — you should see only `fs`, `path`, and the two local check modules. The word `fetch` still appears in the source, but only inside a detection pattern and a message string (the scanner looks for it in hooks); `child_process` does not appear at all, and no network or process-spawning API is imported or called. The only write is `--out`, which refuses to write inside the scanned tree.

## Install / run

Requires Node.js 18+.

```bash
git clone https://github.com/jimsonhardi/twinaudit
cd twinaudit
node twinaudit.js /path/to/your/project
```

Options:

```bash
node twinaudit.js ./my-app --json          # machine-readable
node twinaudit.js ./my-app --format md     # Markdown report
node twinaudit.js ./my-app --out ../report.md --format md
node twinaudit.js ./my-app --no-ignore     # disable all suppression
```

Unknown flags, invalid `--format` values, and missing flag values are
usage errors (exit 2), never silently ignored. `--out` must point
**outside** the scanned directory — twinaudit refuses to overwrite
files inside the tree it is auditing, which is what keeps the scan
read-only. Every report counts **suppressed findings** and **skipped
files** (too large, binary, symlink, unreadable, skipped directory,
with reasons), so a clean result states exactly what it does not cover.

Exit code: `0` no High/Critical findings, `1` at least one
High/Critical finding, `2` usage/IO error — CI-friendly.

## What it checks

### The app

| Rule | Checks |
|---|---|
| SEC-01 | Hardcoded secrets (API keys, tokens, private keys, database URLs with passwords, env-fallback literals, split-string secrets). JWTs are decoded and judged by role: a Supabase **anon key is public by design and is not flagged**; a hardcoded user token is. |
| SEC-02 | Supabase `service_role` exposure — literal key, `NEXT_PUBLIC_` variable, or reference from client-side code. It bypasses Row Level Security, so it is Critical anywhere near the browser. |
| SEC-03 | Row Level Security: tables created without RLS (schema-qualified names like `public.posts` parsed correctly, coverage checked **across all migration files**), permissive `USING (true)` / `WITH CHECK (true)` policies. |
| SEC-04 | CORS wildcard origin. |
| SEC-05 | Dangerous patterns: `eval`, `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, string-built SQL. |
| SEC-06 | Secrets passed to `console.*` (logging the word "token" is fine; logging the token is not). |
| SEC-07 | Mutating API routes (`POST`/`PUT`/`PATCH`/`DELETE`) with no visible authentication check. Heuristic, Medium — verify manually. |
| DEP-01 | Firebase rules: `if true`, any-signed-in-user without ownership, leftover test-mode expiry, public Realtime Database rules, `firebase-admin` in client code. |
| DEP-02 | Deployment exposure: secret-named variables with a browser-public prefix (`NEXT_PUBLIC_`, `VITE_`, …), `.env` files not covered by `.gitignore`, public storage buckets, any-authenticated RLS policies, broad write grants to `anon`. |
| DEP-03 | GitHub Actions: `pull_request_target` checking out PR head code, script injection from issue/PR text, `permissions: write-all`. |

### The agent

| Rule | Checks |
|---|---|
| AGT-01 | MCP server configuration (`.mcp.json`, `claude_desktop_config.json`, …): shell pipes and `sh -c` wrappers, unpinned `npx`/`uvx` packages (rug-pull risk), plaintext secrets in `env`, whole-environment forwarding, filesystem servers scoped to home/root, privileged Docker containers, plaintext `http://` remote servers, wildcard `autoApprove`. |
| AGT-02 | Agent permission settings (`.claude/settings*.json`): `bypassPermissions`, unrestricted `Bash(*)` / `Write(*)` allow-list entries, `additionalDirectories` reaching home/root, `enableAllProjectMcpServers` auto-trust. |
| AGT-03 | **Agent hooks** — the shell commands your agent runs automatically on lifecycle events (`.claude/settings*.json` hooks, Cursor hooks, and hooks defined in a skill's frontmatter). Each command is classified: remote-code download-and-execute, base64 payload execution, credential-file access (`~/.ssh`, `~/.aws/credentials`, keychain), credential/environment exfiltration over the network, destructive commands, `sudo`, inline interpreter code. A `UserPromptSubmit` hook that makes network requests is flagged because every prompt may leave the machine. |
| AGT-04 | `SKILL.md` / `CLAUDE.md` / `AGENTS.md` / `.cursorrules`: hidden Unicode (zero-width, bidi controls, tag characters), wildcard `allowed-tools` in frontmatter, instructions to download-and-execute, read credentials, send `.env` contents, keep secrets from the user, override prior instructions, or disable security controls; opaque base64 blobs. Lines that *warn against* a pattern are not flagged for it. |

## Example output

Real run against the shipped vulnerable fixture (excerpt — the full
run reports all 53 findings):

```text
$ node twinaudit.js fixtures/vuln
twinaudit v0.2.0 — scan of fixtures/vuln
Files scanned: 12
Files skipped: 0
Suppressed findings: 0
Findings: 53 (Critical 16, High 28, Medium 9, Low 0)

[Critical] AGT-03 .claude/settings.json:14 — SessionStart hook downloads remote code and executes it in a shell. Hooks run automatically, without a permission prompt.
         Fix: Hooks must be local, reviewed scripts committed with the project. Remove network downloads, credential access and data sending from hooks.
[High] SEC-03 supabase/migrations/002.sql:1 — Table "public.posts" is created without Row Level Security enabled in any scanned migration.
         Fix: Add ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY; plus policies restricting rows to their owner (e.g. auth.uid() = user_id).
[High] AGT-01 .mcp.json:3 — MCP filesystem server "files" is scoped to home/root or escapes upward (../) — the agent can read credentials anywhere under it.
         Fix: Scope the filesystem server to one project directory only.
```

## Suppression

Create `.twinaudit-ignore` in the scanned root, one entry per line:

```text
# a whole rule
SEC-07
# a path (file or directory)
fixtures
# a rule in one path
lib/legacy.ts:SEC-05
```

Or add an inline comment on the flagged line: `// twinaudit-ignore`
(also `#`, `--`, `/* */`, `<!-- -->` comment forms; the marker inside
a string literal does not suppress). Suppressed findings are counted
in every format, and `--no-ignore` disables suppression entirely —
useful when auditing a repository you do not trust, since the scanned
repo controls its own `.twinaudit-ignore`.

Malformed agent/MCP configuration is a High finding, not a silent
skip, and dangerous hook/command text inside a broken config is still
audited. JSONC (comments, trailing commas) is parsed and audited, and
reported explicitly because strict-JSON clients may ignore the file.

## Redaction

Findings redact secret values that match known patterns (provider prefixes, JWTs, long high-entropy literals) in messages, file paths, and server/env names, in text, JSON, and Markdown output. This is covered by tests that also check 4-6 character fragments. Short or unusual secrets without a recognizable prefix may not be recognized, so review a report before sharing it publicly.

### Redaction limits

Residual risk, stated as-is: a short or unusual secret (under roughly
40 characters, with no recognizable provider prefix and no
high-entropy shape the patterns match) in a file name, path, or
server/env name may not be recognized as a secret and could still
appear in a report. Redaction is pattern-based, so a credential shape
outside the known patterns is outside its coverage. Review a report
before sharing it publicly, as with any scanner output.

## Coverage

Scanned: `.js/.jsx/.ts/.tsx/.mjs/.cjs`, `.py`, `.sql`, `.json`
(including `.mcp.json`, `.claude.json`, `.claude/settings*.json`,
`.cursor/hooks.json`), `.rules`, `.yml/.yaml` (GitHub Actions under
`.github/workflows/`), `.env*`, `.envrc`, `SKILL.md`, `CLAUDE.md`,
`AGENTS.md`, `.cursorrules`. Files over 1 MiB, binary files, and
symlinks are not scanned and are reported as skipped with a reason;
`node_modules`, `.git`, `dist`, `build`, and similar output/vendor
directories are skipped and counted. Other file types (`.toml`,
`.sh`, `Dockerfile`, general Markdown) are out of scope and are not
counted as skipped.

## Honest limitations

- This is **heuristic static analysis**, not a penetration test, not a
  full manual audit, and not a guarantee that a project is secure.
  Verify every finding; expect some false positives and false
  negatives.
- It reads source and config files (JS/TS, SQL, JSON, YAML workflows,
  Firebase rules, env files, agent/skill Markdown). It does not read
  git history — pair it with a dedicated secret scanner such as
  gitleaks or TruffleHog for history, and with your platform's own
  advisors (e.g. Supabase Security Advisor) for live-database state.
- It does not check dependency CVEs, and it does not semantically
  analyze MCP tool descriptions for poisoning — it audits the
  configuration you control.
- Stack coverage is deliberately narrow and deep (Next.js / Supabase /
  Firebase + Claude Code / Cursor style agent configs) rather than
  broad and shallow.
- Suppression and inline-ignore detection are static heuristics:
  multi-line template literals can confuse comment detection, and a
  negation in a skill file only suppresses a pattern it directly
  binds to. `--no-ignore` is the auditable path for untrusted repos.
- Secret redaction is pattern-based; see *Redaction limits* above.
- A Firebase Web API key (`AIza...`) is treated as public only in a
  specifically recognizable web-client config (`apiKey` alongside a
  marker such as `authDomain`/`appId`/`firebaseConfig`, or the public
  `NEXT_PUBLIC_FIREBASE_API_KEY` variable). The same key shape in a
  server file that merely mentions Firebase is still flagged, and a
  minimal client config with no recognizable marker may be flagged
  for review.

## Development

```bash
npm test            # 79 tests: unit per detector + fixture integration
npm run scan:clean  # fixtures/clean  -> 0 findings, exit 0
npm run scan:vuln   # fixtures/vuln   -> 12 files scanned, 53 findings (Critical 16, High 28, Medium 9, Low 0), exit 1
```

All fixture secrets are fake. The scanner's own repository ships a
`.twinaudit-ignore` for its planted-vulnerability fixtures, so
`node twinaudit.js .` is clean.

## License

MIT — see [LICENSE](LICENSE).
