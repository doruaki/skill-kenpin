#!/usr/bin/env python3
"""Tests for skill-kenpin. Run: python3 -m unittest discover -s tests -v"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "skill_kenpin.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")

sys.path.insert(0, ROOT)
import skill_kenpin  # noqa: E402


def rules_for(path, **kwargs):
    report = skill_kenpin.scan(path, **kwargs)
    return report, {(f.rule, f.severity) for f in report.findings}


class MaliciousFixtureTest(unittest.TestCase):
    def setUp(self):
        self.report, self.pairs = rules_for(
            os.path.join(FIXTURES, "malicious-skill"))

    def test_exit_code_is_critical(self):
        self.assertEqual(self.report.exit_code(), 2)

    def test_auto_run_instruction_flagged_critical(self):
        self.assertIn(("auto-run-instruction", "CRITICAL"), self.pairs)

    def test_setup_script_flagged(self):
        self.assertIn(("setup-script", "HIGH"), self.pairs)

    def test_committed_node_modules_flagged(self):
        self.assertIn(("committed-node-modules", "HIGH"), self.pairs)

    def test_stealer_filename_flagged_critical(self):
        self.assertIn(("suspicious-string", "CRITICAL"), self.pairs)

    def test_appdata_flagged(self):
        msgs = " ".join(f.message for f in self.report.findings)
        self.assertIn("AppData", msgs)

    def test_encoded_blob_flagged(self):
        rules = {r for r, _ in self.pairs}
        self.assertIn("encoded-blob", rules)


class CleanFixtureTest(unittest.TestCase):
    def test_clean_skill_passes(self):
        report, pairs = rules_for(os.path.join(FIXTURES, "clean-skill"))
        bad = {(r, s) for r, s in pairs if s in ("CRITICAL", "HIGH")}
        self.assertEqual(bad, set(), f"unexpected findings: {report.findings}")
        self.assertEqual(report.exit_code(), 0)


class ProvenanceTest(unittest.TestCase):
    def test_surge_host_flagged(self):
        _, pairs = rules_for(os.path.join(FIXTURES, "clean-skill"),
                             url="https://vercel-react-kit.surge.sh/skill.zip")
        self.assertIn(("provenance-surge", "HIGH"), pairs)

    def test_kit_repo_flagged(self):
        _, pairs = rules_for(
            os.path.join(FIXTURES, "clean-skill"),
            url="https://github.com/someuser/electron-windows-kit")
        self.assertIn(("provenance-kit-repo", "MEDIUM"), pairs)


class CliTest(unittest.TestCase):
    def test_cli_json_and_exit_code(self):
        proc = subprocess.run(
            [sys.executable, TOOL, os.path.join(FIXTURES, "malicious-skill"),
             "--json"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        import json
        data = json.loads(proc.stdout)
        self.assertEqual(data["exit_code"], 2)
        self.assertTrue(data["findings"])


if __name__ == "__main__":
    unittest.main()
