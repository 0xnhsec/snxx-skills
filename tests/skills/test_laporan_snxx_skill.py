"""Tests for the security/laporan-snxx skill (stdlib only, no live network)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = ROOT / "security" / "laporan-snxx"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


GOOD_REPORT = """# Test finding — app.example

**Report type:** finding
**Prepared:** 2026-12-24
**Authorization / RoE:** SOW-42
**Scope (in):** app.example API
**Scope (out):** third-party services

## Summary

With one authenticated request, `/api/items?id=2` returned another tenant's record.

## Scope and Authorization

Authorization basis: SOW-42. Scope: app.example API.

## Findings

### F-001 — Tenant check skipped on item export

**Status:** proven
**Severity:** high
**Boundary crossed:** tenant data boundary
**Precondition:** authenticated tenant account
**Affected assets / versions:** app.example 1.8
**Evidence:** E1, E2

#### Summary

The export endpoint skips the tenant filter.

#### Reproduction

Request `GET /api/items?id=2` returned record 2 from another tenant (see E1).

#### Observed impact

Read one record belonging to a second tenant.

#### Negative control

Request `GET /api/items?id=1` returned only the caller's record.

#### Remediation

Enforce tenant filter in `export_item()`.

#### Detection

Log `tenant_mismatch` on export lookups.

## Limitations

- Read vs executed: request executed against lab replica; production not tested.
- Coverage gaps: other endpoints not tested.

## Evidence Index

| ID | Kind | Path / URL / commit | SHA-256 | Produced by |
|---|---|---|---|---|
| E1 | command log | evidence/cmd.log | sha256:abc | `curl` |
| E2 | capture | evidence/capture.txt | sha256:def | `curl` |

## Open Items

- Production deployment version unknown.
"""


class FrontmatterTests(unittest.TestCase):
    def test_skill_frontmatter_and_sections(self) -> None:
        text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        desc = re.search(r"^description: (.+)$", text, re.M)
        self.assertIsNotNone(desc)
        self.assertLessEqual(len(desc.group(1)), 60)
        self.assertTrue(desc.group(1).endswith("."))
        for field in ("name: laporan-snxx", "version:", "author:", "license:", "platforms:"):
            self.assertIn(field, text)
        for section in (
            "When to Use",
            "Prerequisites",
            "How to Run",
            "Quick Reference",
            "Procedure",
            "Pitfalls",
            "Verification",
        ):
            self.assertRegex(text, rf"(?m)^## {re.escape(section)}$")
        self.assertIn("Offensive", text)
        for related in re.findall(r"related_skills:\s*\[([^\]]*)\]", text):
            for name in [item.strip() for item in related.split(",") if item.strip()]:
                self.assertTrue(list(ROOT.rglob(f"{name}/SKILL.md")), name)


class ReportLintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lint = staticmethod(
            load_module("report_lint", SKILL_DIR / "scripts" / "report_lint.py").lint
        )

    def test_good_report_passes(self) -> None:
        self.assertEqual(self.lint(GOOD_REPORT), [])

    def test_template_passes_gate(self) -> None:
        template = (SKILL_DIR / "templates" / "offsec-report.md").read_text(encoding="utf-8")
        self.assertEqual(self.lint(template), [])

    def test_flags_hedged_status_and_missing_control(self) -> None:
        bad = GOOD_REPORT.replace("**Status:** proven", "**Status:** probably")
        bad = bad.replace("#### Negative control", "#### Other")
        problems = self.lint(bad)
        self.assertTrue(any("hedged status" in p for p in problems), problems)
        self.assertTrue(any("Negative control" in p for p in problems), problems)

    def test_flags_missing_evidence_and_filler(self) -> None:
        bad = GOOD_REPORT.replace("**Evidence:** E1, E2\n", "")
        bad = bad.replace("#### Reproduction\n\nRequest", "#### Reproduction\n\nIt is important to note that we could potentially request")
        # Removing the evidence line still leaves E1 in Reproduction, so remove all E pointers too.
        bad = bad.replace("(see E1)", "")
        bad = bad.replace("`GET /api/items?id=2` returned record 2 from another tenant", "the endpoint returned a record")
        problems = self.lint(bad)
        self.assertTrue(any("evidence pointer" in p for p in problems), problems)
        self.assertTrue(any("filler/hype" in p for p in problems), problems)

    def test_flags_unresolved_and_missing_index(self) -> None:
        bad = GOOD_REPORT.replace("## Evidence Index", "## Attachments")
        bad += "\nTODO: verify host\n"
        problems = self.lint(bad)
        self.assertTrue(any("Evidence Index" in p for p in problems), problems)
        self.assertTrue(any("unresolved placeholder" in p for p in problems), problems)


class EvidenceManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_module(
            "evidence_manifest", SKILL_DIR / "scripts" / "evidence_manifest.py"
        )

    def test_build_and_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            (evidence / "sub").mkdir(parents=True)
            (evidence / "cmd.log").write_text("GET /api/items?id=2\n", encoding="utf-8")
            (evidence / "sub" / "capture.txt").write_text("session=<REDACTED>\n", encoding="utf-8")
            manifest = root / "evidence.sha256"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.mod.build(evidence, manifest, []), 0)
            text = manifest.read_text(encoding="utf-8")
            self.assertIn("# snxx-evidence-manifest v1", text)
            self.assertNotIn("evidence.sha256", text)
            self.assertEqual(self.mod.verify(manifest, evidence, quiet=True), 0)
            (evidence / "cmd.log").write_text("tampered\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.mod.verify(manifest, evidence, quiet=True), 1)

    def test_manifest_inside_evidence_is_not_self_hashed_and_excludes_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            (evidence / "secret").mkdir(parents=True)
            (evidence / "keep.txt").write_text("keep\n", encoding="utf-8")
            (evidence / "secret" / "token.txt").write_text("token\n", encoding="utf-8")
            manifest = evidence / "evidence.sha256"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.mod.build(evidence, manifest, ["secret"]), 0)
            text = manifest.read_text(encoding="utf-8")
            self.assertIn("keep.txt", text)
            self.assertNotIn("evidence.sha256", text)
            self.assertNotIn("secret", text)
            self.assertEqual(self.mod.verify(manifest, evidence, quiet=True), 0)

    def test_cli_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            evidence.mkdir()
            (evidence / "a.txt").write_text("a\n", encoding="utf-8")
            manifest = root / "m.sha256"
            script = SKILL_DIR / "scripts" / "evidence_manifest.py"
            subprocess.run(
                [sys.executable, str(script), "build", str(evidence), "--out", str(manifest)],
                check=True,
                capture_output=True,
                text=True,
            )
            result = subprocess.run(
                [sys.executable, str(script), "verify", str(manifest), "--root", str(evidence)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("manifest ok", result.stdout)


if __name__ == "__main__":
    unittest.main()
