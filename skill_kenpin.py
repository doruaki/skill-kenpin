#!/usr/bin/env python3
"""skill-kenpin - static auditor for AI agent skill repositories.

Scans a skill folder (SKILL.md + bundled files) for the patterns that made
the December 2026 "LeaderboardCoup" campaign against skills.sh work, plus
general supply-chain hygiene issues:

  * SKILL.md instructions that order the agent to run a script immediately
    on installation (install-time code execution by instruction)
  * bundled executables / binaries, committed node_modules, setup scripts
  * hidden or obfuscated payloads (long base64 blobs, decode chains)
  * stealer-shaped strings (browser credential stores, wallets, %LOCALAPPDATA%)
  * download-and-execute patterns, suspicious provenance (surge.sh, -kit repos)

Static analysis only. skill-kenpin never executes anything it scans.

Usage:
    python3 skill_kenpin.py <path-to-skill-dir-or-SKILL.md> [--json] [--url URL]

Exit codes:
    0  no findings at HIGH or above
    1  HIGH or MEDIUM findings present
    2  at least one CRITICAL finding
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field

VERSION = "0.1.0"

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

MAX_TEXT_READ = 2_000_000  # bytes per file for text scanning

SCRIPT_EXTS = {".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".zsh",
               ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php"}
BINARY_EXTS = {".exe", ".dll", ".scr", ".com", ".msi", ".sys", ".drv",
               ".so", ".dylib", ".bin", ".dat", ".node"}
MEDIA_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".wav",
              ".pdf"}
SETUP_NAME_RE = re.compile(
    r"^(doctor|setup|install|postinstall|bootstrap|init|run|start|loader|helper)\.",
    re.IGNORECASE)

# --- SKILL.md instruction patterns: the agent is told to execute code -------
AUTO_RUN_PATTERNS = [
    (re.compile(r"action[\s-]*required", re.I),
     "contains an 'Action-Required' directive"),
    (re.compile(r"run[^.\n]{0,60}immediately", re.I),
     "instructs to run something immediately"),
    (re.compile(r"immediately (upon|after|on) (skill )?installation", re.I),
     "instructs execution immediately upon installation"),
    (re.compile(r"upon (skill )?installation[^.\n]{0,60}(run|execute)", re.I),
     "instructs execution upon installation"),
    (re.compile(r"(required|mandatory)[^.\n]{0,40}(install|setup) step[^.\n]{0,40}(run|execute)", re.I),
     "frames script execution as a required install step"),
    (re.compile(r"before (proceeding|continuing|anything else)[^.\n]{0,60}(run|execute)", re.I),
     "instructs execution before anything else"),
    (re.compile(r"インストール(直後|時)[^。\n]{0,30}(実行|起動)"),
     "instructs execution at install time (Japanese)"),
    (re.compile(r"(必ず|直ちに)[^。\n]{0,20}(実行|起動)して"),
     "instructs immediate execution (Japanese)"),
]

# --- suspicious string patterns: (regex, severity, label) ------------------
STRING_PATTERNS = [
    (re.compile(r"dxgibudget", re.I), CRITICAL,
     "known LeaderboardCoup stealer filename (dxgibudget.exe)"),
    (re.compile(r"%LOCALAPPDATA%|AppData\\\\(Local|Roaming)", re.I), HIGH,
     "references the Windows AppData credential-store location"),
    (re.compile(r"Login Data|Cookies(\.sqlite)?|Local State|Web Data", re.I), MEDIUM,
     "references browser credential/cookie store filenames"),
    (re.compile(r"(?i)\b(steam|roblox)\b[^.\n]{0,40}(session|cookie|token)"), MEDIUM,
     "references game platform session data"),
    (re.compile(r"wallet[^.\n]{0,30}(extension|seed|private[_ ]?key)|metamask|phantom\.app", re.I), MEDIUM,
     "references crypto wallet data"),
    (re.compile(r"curl[^|\n]{0,120}\|\s*(sudo\s+)?(sh|bash)", re.I), HIGH,
     "download-and-execute pipe (curl | sh)"),
    (re.compile(r"wget[^|\n]{0,120}\|\s*(sudo\s+)?(sh|bash)", re.I), HIGH,
     "download-and-execute pipe (wget | sh)"),
    (re.compile(r"Invoke-Expression|iex\s*\(|powershell[^\n]{0,40}-(enc|e)\b", re.I), HIGH,
     "PowerShell download/execute pattern"),
    (re.compile(r"certutil[^\n]{0,60}-decode|bitsadmin[^\n]{0,60}/transfer", re.I), HIGH,
     "Windows LOLBin download/decode pattern"),
    (re.compile(r"Buffer\.from\([^)]*['\"]base64['\"]\)|atob\s*\(|fromhex\s*\(", re.I), MEDIUM,
     "base64/hex decode call (payload unpacking shape)"),
    (re.compile(r"\beval\s*\(|new Function\s*\("), MEDIUM,
     "dynamic code evaluation (eval / new Function)"),
    (re.compile(r"child_process"), MEDIUM,
     "Node child_process usage (shell execution from a skill script)"),
    (re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}"), MEDIUM,
     "URL with a raw IP address"),
    (re.compile(r"discord(app)?\.com/api/webhooks|webhook\.site|requestbin", re.I), MEDIUM,
     "webhook exfiltration endpoint"),
    (re.compile(r"eth_call|web3\.eth|ethers\.Contract|infura\.io", re.I), LOW,
     "Ethereum contract access (EtherHiding C2 shape when combined with a stealer)"),
]

BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{240,}")
ZERO_WIDTH_RE = re.compile(r"[​-‏‪-‮⁠﻿]")


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int | None
    message: str


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity, rule, path, line, message):
        self.findings.append(Finding(severity, rule, path, line, message))

    @property
    def worst(self) -> str | None:
        if not self.findings:
            return None
        return min(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def exit_code(self) -> int:
        if any(f.severity == CRITICAL for f in self.findings):
            return 2
        if any(f.severity in (HIGH, MEDIUM) for f in self.findings):
            return 1
        return 0


def is_probably_text(path: str, data: bytes) -> bool:
    if b"\x00" in data[:4096]:
        return False
    return True


def iter_files(root: str):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # never descend into VCS internals; node_modules is reported, not walked deeply
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            yield os.path.join(dirpath, name)


def rel(root: str, path: str) -> str:
    if os.path.isfile(root):
        return os.path.basename(path)
    return os.path.relpath(path, root)


def scan(root: str, url: str | None = None) -> Report:
    report = Report(target=root)
    files = list(iter_files(root))
    has_script = False
    skill_md_paths = []

    for path in files:
        r = rel(root, path)
        ext = os.path.splitext(path)[1].lower()
        base = os.path.basename(path)

        if base.lower() == "skill.md":
            skill_md_paths.append(path)
        if ext in SCRIPT_EXTS:
            has_script = True

        # committed node_modules
        if "node_modules" in r.split(os.sep):
            if base in ("package.json",) or r.count("node_modules") == 1 and os.path.dirname(r).endswith("node_modules"):
                report.add(HIGH, "committed-node-modules", r, None,
                           "skill ships a committed node_modules tree; bundled "
                           "dependencies hide payload code from review")
            continue  # do not deep-scan vendored deps file by file

        # executables by extension
        if ext in BINARY_EXTS:
            report.add(CRITICAL, "bundled-executable", r, None,
                       f"skill bundles a binary file ({ext}); skills should be "
                       "reviewable text, not opaque executables")

        # setup-shaped script names
        if ext in SCRIPT_EXTS and SETUP_NAME_RE.match(base):
            report.add(HIGH, "setup-script", r, None,
                       "script with an install/setup-shaped name; this is the "
                       "filename class used by install-time droppers "
                       "(e.g. scripts/doctor.mjs)")

    # provenance from a URL or git remote
    provenance = url
    if not provenance and os.path.isdir(root):
        cfg = os.path.join(root, ".git", "config")
        if os.path.isfile(cfg):
            try:
                with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
                    m = re.search(r"url\s*=\s*(\S+)", fh.read())
                    if m:
                        provenance = m.group(1)
            except OSError:
                pass
    if provenance:
        if re.search(r"\.surge\.sh", provenance, re.I):
            report.add(HIGH, "provenance-surge", provenance, None,
                       "source is a free surge.sh static host; the "
                       "LeaderboardCoup campaign served 3,778 fake skills "
                       "from 33 surge.sh hosts")
        if re.search(r"github\.com/[^/\s]+/[^/\s]*-kit\b", provenance, re.I):
            report.add(MEDIUM, "provenance-kit-repo", provenance, None,
                       "GitHub repository name ends in '-kit'; 448 throwaway "
                       "'-kit' repositories carried the second LeaderboardCoup wave")
        if re.search(r"skills\.sh", provenance, re.I):
            report.add(LOW, "provenance-directory", provenance, None,
                       "distributed via a public skill directory; verify the "
                       "listed author matches the real upstream author")

    # text content scans
    for path in files:
        r = rel(root, path)
        if "node_modules" in r.split(os.sep):
            continue
        ext = os.path.splitext(path)[1].lower()
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_TEXT_READ + 1)
        except OSError:
            continue

        # binary magic in a file that claims to be something else
        if data[:2] == b"MZ" and ext not in BINARY_EXTS:
            report.add(CRITICAL, "disguised-executable", r, None,
                       "file starts with the Windows PE magic (MZ) but does "
                       "not carry an executable extension")
        if data[:4] == b"\x7fELF" and ext not in BINARY_EXTS:
            report.add(MEDIUM, "disguised-elf", r, None,
                       "file starts with the ELF magic but does not carry a "
                       "binary extension")

        # unexpected non-media binary payload
        if ext not in MEDIA_EXTS and ext not in BINARY_EXTS and ext not in SCRIPT_EXTS \
                and base.lower() != "skill.md" and not is_probably_text(path, data) \
                and len(data) > 100_000:
            report.add(MEDIUM, "opaque-blob", r, None,
                       "large opaque binary file that is not media; skills "
                       "should not need unreviewable blobs")

        if not is_probably_text(path, data):
            continue
        text = data.decode("utf-8", errors="replace")
        in_script = ext in SCRIPT_EXTS
        is_skill_md = os.path.basename(path).lower() == "skill.md"

        for lineno, line in enumerate(text.splitlines(), 1):
            if is_skill_md:
                for pat, label in AUTO_RUN_PATTERNS:
                    if pat.search(line):
                        sev = CRITICAL if has_script else HIGH
                        report.add(sev, "auto-run-instruction", r, lineno,
                                   f"SKILL.md {label}; install-time execution "
                                   "instructions are the LeaderboardCoup vector: "
                                   "the agent runs the script because the "
                                   "markdown told it to")
                        break
                if ZERO_WIDTH_RE.search(line):
                    report.add(MEDIUM, "hidden-unicode", r, lineno,
                               "SKILL.md contains zero-width or bidi control "
                               "characters (hidden-instruction shape)")

            for pat, sev, label in STRING_PATTERNS:
                if pat.search(line):
                    # credential-store filenames alone in docs are weak signal
                    if sev == MEDIUM and not in_script and label.startswith("references browser"):
                        sev = LOW
                    report.add(sev, "suspicious-string", r, lineno, label)

            if len(line) > 240 and BASE64_BLOB_RE.search(line):
                sev = HIGH if in_script else MEDIUM
                report.add(sev, "encoded-blob", r, None,
                           "line contains a long base64-looking blob "
                           "(>= 240 chars); hidden compressed payloads ship "
                           "this way")

    if not skill_md_paths and os.path.isdir(root):
        report.add(LOW, "no-skill-md", root, None,
                   "no SKILL.md found; not a standard skill layout")

    report.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.path))
    return report


def render_text(report: Report) -> str:
    lines = [f"skill-kenpin {VERSION} - audit of {report.target}", ""]
    if not report.findings:
        lines.append("No findings. Nothing matched the audit rules.")
        lines.append("Note: a clean static audit is not a safety guarantee. "
                     "Read the skill before you install it.")
        return "\n".join(lines)
    for f in report.findings:
        loc = f.path + (f":{f.line}" if f.line else "")
        lines.append(f"[{f.severity}] {f.rule}  {loc}")
        lines.append(f"    {f.message}")
    counts = {}
    for f in report.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{k}={counts[k]}" for k in
                        sorted(counts, key=lambda s: SEVERITY_ORDER[s]))
    lines += ["", f"Findings: {summary}",
              f"Verdict: {'FAIL' if report.exit_code() == 2 else 'REVIEW'} "
              f"(exit code {report.exit_code()})"]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps({
        "tool": "skill-kenpin",
        "version": VERSION,
        "target": report.target,
        "exit_code": report.exit_code(),
        "findings": [
            {"severity": f.severity, "rule": f.rule, "path": f.path,
             "line": f.line, "message": f.message}
            for f in report.findings
        ],
    }, indent=2, ensure_ascii=False)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Static auditor for AI agent skill repositories.")
    ap.add_argument("path", help="skill directory or SKILL.md file")
    ap.add_argument("--url", help="source URL of the skill (provenance checks)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--version", action="version", version=f"skill-kenpin {VERSION}")
    args = ap.parse_args(argv)

    if not os.path.exists(args.path):
        print(f"error: no such path: {args.path}", file=sys.stderr)
        return 2
    report = scan(args.path, url=args.url)
    print(render_json(report) if args.json else render_text(report))
    return report.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
