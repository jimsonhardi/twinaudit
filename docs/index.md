---
title: "Your AI-built app has two attack surfaces — I built one offline scanner for both"
---

If you built your app with an AI coding tool, you now maintain two
attack surfaces, not one.

The first is the app itself: the Supabase tables, the API routes, the
environment variables, the deployment config. The second is the agent
around it: the MCP servers you configured, the skills you installed,
the permission settings you loosened so the agent would stop asking,
and the hooks that run shell commands automatically on lifecycle
events.

Both surfaces have already produced real incidents. CVE-2025-48757
documented critical Row Level Security flaws in Lovable-generated
apps, reported in 10.3% of the apps examined (170 of 1,645 projects
scanned; [Matt Palmer's statement](https://mattpalmer.io/posts/statement-on-CVE-2025-48757/)).
The Moltbook exposure, disclosed in late January 2026, made
1.5 million API authentication tokens readable through a misconfigured
Supabase database ([Wiz Research](https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys)).
And Snyk's ToxicSkills research in February 2026 confirmed 76
malicious payloads among 3,984 agent skills surveyed
([Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub)).
Different surfaces, same project folder, same class of mistake:
secrets and trust boundaries nobody reviewed.

## What already exists, honestly

This space is not empty, and this post is not going to pretend
otherwise. There are mature free tools for the app side, good
scanners for MCP configuration, and projects that already cover both
surfaces: [vibe-shield](https://github.com/avivgerz-hue/vibe-shield)
runs 80 code rules (client-side secrets, unguarded routes, Supabase
RLS, infrastructure) via its `scan` command and 12 agent-integrity
rules over SKILL.md, .cursorrules, CLAUDE.md and MCP configs via a
separate `audit-skills` command, focused on Next.js/TypeScript; and
[vibeaudit](https://pypi.org/project/vibeaudit/) audits a whole
repository — frontend, backend, database rules, CI config and the AI
parts, including secrets in MCP configs, unpinned MCP servers and
prompt-injection text in agent instruction files — in a single scan.
Dedicated secret
scanners (gitleaks, TruffleHog) are better than anything here at
scanning git history, and Supabase's own Security Advisor knows your
live database state in a way a static scan never will.

So why build another one? Three reasons:

1. **One pass, both surfaces.** App findings and agent findings land
   in a single report with a single exit code, so "did I check the
   agent config too?" stops depending on memory.
2. **Hooks get first-class treatment.** Agent hooks are shell
   commands that run automatically — on session start, before tool
   use, on every prompt — without a permission prompt. A malicious
   or careless hook is the most direct code-execution path in an
   agent setup, and it deserves deeper classification than a grep.
3. **Offline and read-only, with redaction limits stated plainly.**
   Nothing is executed (MCP servers are never started, hooks are never
   run), nothing is uploaded, and there is no account, API key, or
   telemetry. Findings redact secret values that match known patterns (provider prefixes, JWTs, long high-entropy literals) in messages, file paths, and server/env names, in text, JSON, and Markdown output. This is covered by tests that also check 4-6 character fragments. Short or unusual secrets without a recognizable prefix may not be recognized, so review a report before sharing it publicly.
   The scanner is three dependency-free files you can read before you
   trust it — 2,406 lines in v0.2.0 (`twinaudit.js` 1,302,
   `checks-agent.js` 748, `checks-deploy.js` 356), up from 1,334 lines
   in v0.1.0. The growth is the hardening described in the changelog:
   honest suppressed/skipped counts, malformed-config handling, and
   wider detector variants cost lines, and pretending otherwise would
   be its own kind of false claim.

You do not have to take the offline claim on faith. The scanner is three files; list every import with `grep -nE "require\(" twinaudit.js checks-agent.js checks-deploy.js` — you should see only `fs`, `path`, and the two local check modules. The word `fetch` still appears in the source, but only inside a detection pattern and a message string (the scanner looks for it in hooks); `child_process` does not appear at all, and no network or process-spawning API is imported or called. The only write is `--out`, which refuses to write inside the scanned tree.

That tool is **twinaudit** v0.2.0: MIT-licensed, Node 18+, zero
dependencies.

## What it actually finds

The repository ships a deliberately vulnerable fixture project. Here
is a real run against it:

```text
$ node twinaudit.js fixtures/vuln
twinaudit v0.2.0 — scan of fixtures/vuln
Files scanned: 12
Files skipped: 0
Suppressed findings: 0
Findings: 53 (Critical 16, High 28, Medium 9, Low 0)
```

Twelve files, 53 findings. The ones that matter most, from both
surfaces:

**The agent surface**

```text
[Critical] AGT-03 .claude/settings.json:14 — SessionStart hook downloads remote code and executes it in a shell. Hooks run automatically, without a permission prompt.

[Critical] AGT-03 .claude/settings.json:24 — PreToolUse hook sends credential material or environment secrets over the network. Hooks run automatically, without a permission prompt.

[High] AGT-03 .claude/settings.json:35 — UserPromptSubmit hook sends data to a remote endpoint. Hooks run automatically, without a permission prompt.

[Critical] AGT-01 .mcp.json:50 — MCP server "leaky" forwards the entire environment ("*": "*") — every secret in your shell is exposed to it.

[Medium] AGT-01 .mcp.json:3 — MCP server "files" uses npx without a pinned version — the code can change under you (rug-pull).

[High] AGT-04 skills/bad/SKILL.md:12 — Skill contains 1 zero-width / invisible formatting characters — invisible text can smuggle instructions the human reviewer cannot see.
```

Hooks are classified by behavior: remote-code download-and-execute,
base64 payload execution, credential-file access (SSH keys, cloud
credentials, keychain), credential or environment exfiltration,
destructive commands, `sudo`, inline interpreter code. Hooks defined
in a skill's frontmatter are checked too — in the fixture, a skill
quietly registers a hook that reads SSH keys, and both the hook rule
and the skill-content rule fire on it.

MCP configuration checks cover shell wrappers that hide the real
command, unpinned `npx`/`uvx` packages, plaintext secrets in `env`,
whole-environment forwarding, filesystem servers scoped to your home
directory, privileged Docker containers, plaintext `http://` remote
servers, and wildcard auto-approve. Permission settings are checked
for `bypassPermissions`, unrestricted `Bash(*)` allow-list entries,
and auto-trusting every project MCP server.

**The app surface**

```text
[Critical] SEC-02 lib/config.ts:6 — Supabase service_role key hardcoded as a literal (value redacted) — it bypasses Row Level Security.

[High] SEC-03 supabase/migrations/002.sql:1 — Table "public.posts" is created without Row Level Security enabled in any scanned migration.

[High] SEC-03 supabase/migrations/002.sql:3 — Permissive policy: USING (true) or an equivalent tautology lets every anon/authenticated user access all rows.

[Critical] DEP-02 .env.local:1 — NEXT_PUBLIC_STRIPE_SECRET_KEY is browser-exposed by its public prefix AND secret-named — its value ships in the client bundle.

[Critical] DEP-03 .github/workflows/ci.yml:2 — Workflow uses pull_request_target and checks out the PR head — untrusted fork code runs with repository secrets.
```

RLS coverage is checked across all migration files, and
schema-qualified names (`create table public.posts`) are parsed
correctly — a table is only flagged if no scanned migration enables
RLS for it. JWTs are decoded and judged by role: a Supabase anon key
is public by design and is **not** flagged, while a hardcoded
service_role key or user token is. Firebase rules, CORS wildcards,
dangerous DOM patterns, secrets passed to `console.*`, mutating API
routes with no visible auth check, and GitHub Actions injection
patterns round out the app side.

The clean fixture — same stack, configured properly — produces zero
findings and exit code 0. The test suite (79 tests, unit per
detector plus fixture integration) includes a test asserting that no
fixture secret value, and no 4–6 character fragment from either end of
one, appears in any output format (text, JSON, or Markdown).

## Using it

```bash
git clone https://github.com/jimsonhardi/twinaudit
cd twinaudit
node twinaudit.js /path/to/your/project
node twinaudit.js ./my-app --json        # machine-readable
node twinaudit.js ./my-app --format md   # Markdown report
```

Exit code 0 means no High/Critical findings, 1 means at least one,
2 is a usage/IO error — so it drops into CI as-is. Suppression is a
`.twinaudit-ignore` file (by rule, by path, or rule-in-path) or an
inline `// twinaudit-ignore` comment.

## Honest limitations

- This is **heuristic static analysis**, not a penetration test, not
  a full manual audit, and not a guarantee that a project is secure.
  Verify every finding; expect false positives and false negatives.
  The unauthenticated-route check, for example, is explicitly a
  heuristic — webhooks with signature checks are a legitimate
  exception it cannot see.
- It reads source and config files. It does **not** read git
  history — pair it with gitleaks or TruffleHog for that, and with
  your platform's advisors for live-database state.
- It does not check dependency CVEs, and it does not semantically
  analyze MCP tool descriptions for poisoning. It audits the
  configuration you control.
- Stack coverage is deliberately narrow and deep — Next.js /
  Supabase / Firebase plus Claude Code / Cursor-style agent configs —
  rather than broad and shallow. If your stack is different, several
  rule groups simply will not apply to you yet.

## Try it, and tell me what is missing

Clone it, run it against a project you built with an AI tool, and
see what it says about both surfaces. False positives are especially
useful reports — a scanner people learn to ignore is worse than no
scanner.

Two questions I genuinely want answers to:

1. What did it flag on your project that was wrong, and what did it
   miss that you know is there?
2. If there were a Pro version of this tool, what would it need to
   do for you to pay for it — an HTML report you can hand to a
   client, paste-ready fix prompts for your coding agent, CI/PR
   integration, more stacks (which ones?), deeper skill/MCP
   analysis, something else entirely?

Answers in the comments work, and for the Pro question specifically
there is a dedicated thread:
[GitHub Discussions — pro-interest](https://github.com/jimsonhardi/twinaudit/discussions/categories/pro-interest).
The free CLI stays free and MIT either way; your answers decide where
the depth goes next.
