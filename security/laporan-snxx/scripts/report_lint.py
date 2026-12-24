#!/usr/bin/env python3
"""Lint an offensive security report for evidence-gate violations.

This is a report gate, not an editor. It exits non-zero when the draft contains
filler/hype, a hedged or invalid status, emoji/score theater, missing required
sections, a finding without status/boundary/precondition/evidence/proof/impact/
negative control, an evidence pointer absent from the evidence index, or
unresolved placeholders. It cannot judge technical correctness.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

STATUSES = ("hypothesis", "proven", "dormant", "retracted", "duplicate", "submitted")

BANNED = (
    "it is important to note", "it should be noted", "in conclusion", "to summarize",
    "delve", "leverage", "utilize", "in order to", "due to the fact that",
    "a wide range of", "ever-evolving", "landscape", "realm", "testament",
    "best-in-class", "cutting-edge", "best report", "publishable as-is",
    "sufficient for scoring", "reads as a", "could potentially", "may allow an attacker",
    "seamless", "robust", "comprehensive", "powerful", "clearly", "obviously",
    "simply", "trivial", "easy to", "notable", "significant", "foster", "unlock",
    "state-of-the-art", "game-changing", "revolutionary", "world-class",
    "guarantees", "menjamin", "significant impact",
)
HEDGE_RE = re.compile(r"\b(?:probably|maybe|likely|possibly|might|seems?)\b", re.IGNORECASE)
STATUS_LINE_RE = re.compile(r"^\s*(?:[-+]\s*)?status\s*:\s*([A-Za-z_-]+)", re.IGNORECASE)
FINDING_HEAD_RE = re.compile(r"^###\s+F-\d+\b", re.IGNORECASE)
SECTION_RE = re.compile(r"^##\s+(.+?)\s*$")
EVIDENCE_RE = re.compile(r"(?:\bE\d+\b|sha256|git show|chain[:=]|evidence/)", re.IGNORECASE)
EMOJI_RE = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF]")
UNRESOLVED = (
    "[needs evidence]", "[needs source]", "[data needed]", "[unverified]",
    "[insert", "todo", "tbd", "fixme", "placeholder",
)


def strip_html_comments(text: str) -> str:
    """Replace HTML comments with whitespace while preserving line count."""

    def replace(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    return re.sub(r"<!--.*?-->", replace, text, flags=re.DOTALL)


def code_lines(lines: list[str]) -> set[int]:
    """Return 0-based line indexes that are inside fenced code blocks."""
    inside: set[int] = set()
    fence: str | None = None
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        marker = stripped[:3]
        if marker in ("```", "~~~"):
            inside.add(index)
            if fence is None:
                fence = marker
            elif marker == fence:
                fence = None
            continue
        if fence is not None:
            inside.add(index)
    return inside


def normalize(line: str) -> str:
    return line.replace("*", "").replace("_", "")


def section_text(lines: list[str], name: str) -> tuple[int, str] | None:
    """Return (heading line number, text) for the first matching ## section."""
    for index, line in enumerate(lines):
        match = SECTION_RE.match(line)
        if match and re.search(rf"\b{name}\b", match.group(1), re.IGNORECASE):
            body: list[str] = []
            for candidate in lines[index + 1:]:
                if SECTION_RE.match(candidate):
                    break
                body.append(candidate)
            return index + 1, "\n".join(body)
    return None


def finding_blocks(lines: list[str]) -> list[tuple[int, list[str]]]:
    blocks: list[tuple[int, list[str]]] = []
    for index, line in enumerate(lines):
        if FINDING_HEAD_RE.match(line):
            body: list[str] = []
            for candidate in lines[index + 1:]:
                if re.match(r"^#{2,3}\s", candidate):
                    break
                body.append(candidate)
            blocks.append((index + 1, body))
    return blocks


def lint(text: str) -> list[str]:
    problems: list[str] = []
    lines = strip_html_comments(text).splitlines()
    fenced = code_lines(lines)

    if not text.strip():
        return ["empty report"]

    # Prose checks: filler, emoji, hedged/invalid status, unresolved markers.
    for index, line in enumerate(lines):
        number = index + 1
        if index in fenced:
            continue
        lower = line.lower()
        for phrase in BANNED:
            if phrase in lower:
                problems.append(f"line {number}: filler/hype phrase {phrase!r}")
                break
        if EMOJI_RE.search(line):
            problems.append(f"line {number}: emoji/score theater in report body")
        plain = normalize(line)
        status_match = STATUS_LINE_RE.search(plain)
        if status_match:
            value = status_match.group(1).lower()
            if HEDGE_RE.search(status_match.group(1)):
                problems.append(
                    f"line {number}: hedged status; use one of {', '.join(STATUSES)}"
                )
            elif value not in STATUSES and value not in ("n/a",):
                problems.append(
                    f"line {number}: invalid status {value!r}; use one of {', '.join(STATUSES)}"
                )
        for marker in UNRESOLVED:
            if marker in lower:
                problems.append(f"line {number}: unresolved placeholder {marker!r}")
                break

    # Required sections.
    required = {
        "Summary": "summary",
        "Scope": "scope",
        "Findings": "findings?",
        "Limitations": "limitations?",
    }
    for label, pattern in required.items():
        if not any(
            index not in fenced
            and (match := SECTION_RE.match(line))
            and re.search(rf"\b{pattern}\b", match.group(1), re.IGNORECASE)
            for index, line in enumerate(lines)
        ):
            problems.append(f"missing '## {label}' section")

    index_section = section_text(lines, "evidence\\s+index")
    if index_section is None:
        problems.append("missing '## Evidence Index' section")
        index_ids: set[str] = set()
        index_body = ""
    else:
        heading_line, index_body = index_section
        index_ids = set(re.findall(r"\bE\d+\b", index_body))
        if not index_ids:
            problems.append(
                f"line {heading_line}: evidence index has no E-<n> entries"
            )

    limitations = section_text(lines, "limitations?")
    if limitations is not None:
        heading_line, body = limitations
        content = re.sub(r"\s+", " ", body).strip()
        if len(content) < 10:
            problems.append(
                f"line {heading_line}: Limitations section is empty; state what was not tested"
            )

    # Authorization/scope record must be referenced.
    prose = "\n".join(line for index, line in enumerate(lines) if index not in fenced)
    if not re.search(r"\b(?:authorization|authorisation|roe|rules of engagement)\b", prose, re.IGNORECASE):
        problems.append("no authorization or RoE reference found in the report")

    blocks = finding_blocks(lines)
    referenced_ids: set[str] = set()
    if not blocks:
        findings = section_text(lines, "findings?")
        body = findings[1] if findings else ""
        if not re.search(r"\bno\s+(?:proven\s+|confirmed\s+)?findings?\b", body, re.IGNORECASE):
            problems.append(
                "no F-<n> finding block found, and Findings does not state 'No proven findings'"
            )
    for number, block_lines in blocks:
        # Remove fenced code for structural keyword checks, keep for evidence pointers.
        structural = "\n".join(
            line for offset, line in enumerate(block_lines)
            if (number + offset) not in fenced
        )
        lower = structural.lower()
        block_text = "\n".join(block_lines)

        status_match = STATUS_LINE_RE.search(normalize(structural))
        if not status_match:
            problems.append(f"finding at line {number}: missing Status line")
        elif status_match.group(1).lower() not in STATUSES:
            problems.append(
                f"finding at line {number}: status must be one of {', '.join(STATUSES)}"
            )

        if not EVIDENCE_RE.search(block_text):
            problems.append(
                f"finding at line {number}: no evidence pointer (E-<n>, sha256, git show, chain:)"
            )
        for label, pattern in (
            ("Boundary", r"\bboundary\b"),
            ("Precondition", r"\bprecondition\b"),
            ("Reproduction/Proof", r"\b(?:reproduction|repro|proof of concept|poc)\b"),
            ("Impact", r"\bimpact\b"),
            ("Negative control", r"negative\s+control"),
            ("Remediation", r"\bremediation\b"),
            ("Detection", r"\bdetection\b"),
        ):
            if not re.search(pattern, lower):
                problems.append(f"finding at line {number}: missing {label} field/section")

        referenced_ids.update(re.findall(r"\bE\d+\b", block_text))

    missing_in_index = sorted(referenced_ids - index_ids)
    if missing_in_index:
        problems.append(
            "finding refers to evidence not listed in Evidence Index: "
            + ", ".join(missing_in_index)
        )

    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        text = args.report.read_text(encoding="utf-8-sig")
    except OSError as exc:
        print(f"cannot read report: {exc}", file=sys.stderr)
        return 2
    problems = lint(text)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} report-gate problem(s); do not submit this draft.")
        return 1
    print("report gate ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
