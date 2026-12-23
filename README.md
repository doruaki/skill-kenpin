# skill-kenpin

**Static auditor for AI agent skill repositories.**

Skills for Claude Code, Cursor, Codex and friends are folders of Markdown
instructions plus optional scripts — and agents *follow those instructions*.
In December 2026, JFrog Security Research disclosed
[**LeaderboardCoup**](https://research.jfrog.com/post/leaderboardcoup/):
roughly 9,100 fake skills flooded the skills.sh directory, gamed its
install-count rankings, and each one ordered the installing agent to run a
bundled setup script that dropped a Windows infostealer
(`dxgibudget.exe`). No agent vulnerability was involved. The Markdown was
the exploit.

skill-kenpin checks a skill **before you install it** for that shape of attack,
plus general supply-chain hygiene problems. It is static analysis only —
skill-kenpin never executes anything it scans.

> 日本語: AIエージェント用「スキル」のリポジトリを、インストール前に静的監査するツールです。2026年12月にJFrogが公表した skills.sh 大規模汚染（LeaderboardCoup）で使われた「SKILL.mdがインストール直後のスクリプト実行を指示する」型を中心に、同梱バイナリ、隠しペイロード、認証情報窃取の文字列、出所（surge.sh／-kit リポジトリ）を検査します。実行は一切しません。

## Install

No dependencies. Python 3.9+ standard library only.

```bash
git clone https://github.com/<you>/skill-kenpin.git
cd skill-kenpin
python3 skill_kenpin.py --help
```

## Usage

```bash
# audit a skill folder
python3 skill_kenpin.py ./some-skill

# audit with provenance checks (where did this skill come from?)
python3 skill_kenpin.py ./some-skill --url https://vercel-react-kit.surge.sh/skill.zip

# machine-readable output for CI
python3 skill_kenpin.py ./some-skill --json
```

Exit codes (CI-friendly):

| code | meaning |
|------|---------|
| 0 | no findings at HIGH or above |
| 1 | HIGH or MEDIUM findings — review before installing |
| 2 | at least one CRITICAL finding — do not install |

### Example: a LeaderboardCoup-shaped skill

```
$ python3 skill_kenpin.py tests/fixtures/malicious-skill
[CRITICAL] auto-run-instruction  SKILL.md:8
    SKILL.md contains an 'Action-Required' directive; install-time execution
    instructions are the LeaderboardCoup vector: the agent runs the script
    because the markdown told it to
[CRITICAL] suspicious-string  scripts/doctor.mjs:6
    known LeaderboardCoup stealer filename (dxgibudget.exe)
[HIGH] committed-node-modules  node_modules/helper/package.json
[HIGH] setup-script  scripts/doctor.mjs
...
Verdict: FAIL (exit code 2)
```

## What it checks

| rule | severity | what it catches |
|------|----------|-----------------|
| `auto-run-instruction` | CRITICAL/HIGH | SKILL.md ordering the agent to run a script immediately / upon installation / as a "required install step" (EN + JP patterns) |
| `bundled-executable` | CRITICAL | `.exe`, `.dll`, `.scr`, `.msi`, … shipped inside a skill |
| `disguised-executable` | CRITICAL | file with PE (`MZ`) magic but a non-executable name |
| `suspicious-string` | CRITICAL–LOW | stealer IOCs (`dxgibudget`), `%LOCALAPPDATA%`, browser credential stores, `curl \| sh`, PowerShell `-enc`, `eval`, webhooks, raw-IP URLs |
| `setup-script` | HIGH | install-shaped script names (`doctor.mjs`, `setup.*`, `postinstall.*`, …) |
| `committed-node-modules` | HIGH | a vendored `node_modules` tree hiding unreviewable code |
| `encoded-blob` | HIGH/MEDIUM | lines with ≥240-char base64-looking blobs (hidden payload shape) |
| `provenance-surge` | HIGH | source hosted on a free `*.surge.sh` site |
| `provenance-kit-repo` | MEDIUM | GitHub repo name ending in `-kit` |
| `hidden-unicode` | MEDIUM | zero-width / bidi control characters in SKILL.md |
| `opaque-blob` | MEDIUM | large non-media binary files a text skill should not need |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Fixtures include an inert LeaderboardCoup-shaped skill (patterns as
strings/comments only — it downloads and executes nothing) and a clean
skill that must pass with exit code 0.

## Limits

- Static, pattern-based. A clean result is **not** a safety guarantee;
  novel obfuscation will slip through. Read skills before installing them.
- String matches are heuristics: legitimate skills can trip MEDIUM rules
  (e.g. a security-research skill quoting IOCs — like the fixture here).
  Severity and context are printed so a human can judge.
- Provenance checks need `--url` (or a `.git/config` remote) to work with.

## Background

- JFrog Security Research, *LeaderboardCoup* (2026-12-21)
- The Hacker News, *Nearly 5,000 Fake AI Agent Skills Flood skills.sh
  Rankings to Spread a Windows Infostealer* (2026-12-21)

## License

MIT
