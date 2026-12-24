---
name: laporan-snxx
description: Offensive security reporting with evidence gates.
version: 1.0.0
author: 0xnhsec (RedWolf), Snxx Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  snxx:
    tags: [offsec, red-team, reporting, evidence, pentest, bug-bounty, exploit, writeup, verification]
    category: security
    related_skills: [grounded-citations]
---

# Laporan Snxx Skill

Universal, evidence-gated reporting for offensive security work: red team, penetration tests, bug-bounty/SRC findings, exploit PoCs, reverse-engineering writeups, CTF reports, and authorized security research. It turns verified facts into a report another operator can re-check mechanically. It does not authorize, discover, or exploit targets by itself; when scope or authorization is missing, stop at the gate.

## When to Use

- After or during an **authorized** offensive engagement, when a finding, PoC, attack path, or final report must be written.
- Drafting or updating a vulnerability report, pentest report, BBP/SRC submission, exploit writeup, CTF writeup, or security research report.
- Reviewing a draft for unsupported claims, missing evidence, inflated severity, or missing limitations.
- User says "laporan", "buat laporan", "tulis temuan", "writeup", "PoC report", "security report", "red-team report", or asks to verify a draft before handoff.

**Don't use for:** unauthorized testing or improvised targets; general product docs, READMEs, or marketing copy; pure academic paper drafting (use `grounded-citations` for citation grounding); discovery-only work with no finding yet (do discovery first, return when evidence exists).

## Prerequisites

- Written authorization or an owned lab/CTF rule set recorded before active work: target scope, exclusions, window, allowed techniques, impact limits, emergency contact, and evidence handling.
- Evidence directory with raw artifacts available through `read_file` or `terminal`: command logs, HTTP captures, screenshots, hashes, versions/commits, timestamps.
- Python 3 for the two stdlib scripts: `scripts/report_lint.py` and `scripts/evidence_manifest.py`.
- A case workspace outside the target tree; never store secrets or live credentials in the report.
- Tools used while drafting: `terminal`, `read_file`, `write_file`, `patch`, `search_files`, `web_extract`, `delegate_task`.

## How to Run

Let `SKILL_DIR` be the skill directory returned by the skill loader (do not assume the working directory is the skill directory).

1. Read `templates/offsec-report.md` with `read_file`, then create the draft with `write_file` in the case workspace using `YYYY-MM-DD_<type>-<target>-report.md` (or under `docs/` if the project has one).
2. Build the evidence hash manifest once artifacts stop changing:

   ```bash
   python "$SKILL_DIR/scripts/evidence_manifest.py" build <evidence-dir> --out <case>/evidence.sha256
   python "$SKILL_DIR/scripts/evidence_manifest.py" verify <case>/evidence.sha256 --root <evidence-dir>
   ```

3. Run the mechanical report gate before every handoff:

   ```bash
   python "$SKILL_DIR/scripts/report_lint.py" <report.md>
   ```

   Exit code `0` is required. A non-zero exit prints line-addressed problems; fix the report or move unresolved items to **Open items** and do not submit.

## Quick Reference

| Item | Allowed values / form |
|---|---|
| Finding status | `hypothesis`, `proven`, `dormant`, `retracted`, `duplicate`, `submitted` |
| Evidence pointer | `E1`, `sha256:<hex>`, `git show <rev>:<path>`, `chain:<hex>`, artifact path under `evidence/` |
| Execution label | `read`, `executed`, `UNTESTED` (with required host), never `FAILED` for an unrun harness |
| Evidence scope | keep `local`, `source`, and `live` observations separate |
| Missing fact | `[NEEDS EVIDENCE]`, `[NEEDS SOURCE]`, `[DATA NEEDED]`, `[UNVERIFIED]` in working drafts only |
| Source depth | `[FULL]` (relevant text read) or `[ABS]` (abstract only) for external references |
| Report language | user's language by default; venue/program language when specified |
| Output name | `YYYY-MM-DD_<type>-<target>-report.md`; optional PDF via `pdf` skill |

## Procedure

1. **Authorization gate.** Record authorization document/ID, in-scope and out-of-scope assets, engagement window, allowed/forbidden techniques, impact limits, evidence storage, and cleanup owner. If any is missing for an active third-party test, stop and write the gap instead of a report. Completion: header fields in the template are filled with a citable authorization reference (or owned-lab/CTF statement).

2. **Define claim and proof plan.** For each candidate finding (or research question) write: one claim, the exact evidence that would prove it, the negative control that would rule out the alternative explanation, and the success criterion. Replace vague goals ("check security") with a bounded question. Completion: every planned `F-*` has a falsifiable claim and a planned proof/negative control.

3. **Capture reproducible evidence.** For every `E-*` record kind, path/URL/commit, command, timestamp, host/lab, tool and target versions, parameters/seeds, result, and hash. Mark each artifact `read` or `executed`; mark scope as `local`, `source`, or `live`. Run untested harnesses as `UNTESTED` naming the required host — never downgrade to `FAILED`. Build the manifest with `evidence_manifest.py build`; hashes must cover the exact artifact claimed (whole file vs excerpt must be stated). Completion: each evidence item has an ID and a re-derivable hash or pointer, and the manifest verifies.

4. **Classify and draft.** Assign one status from the status model to every finding; use `hypothesis` when version, reachability, or proof is incomplete, and `dormant` when the defect exists but required state is absent on target. Separate observation, inference, and speculation in prose. Verify every external reference (CVE/advisory/vendor note/paper) through `web_extract` or the publisher; never invent a CVE, URL, quote, number, or result. Record contrary or null findings rather than hiding them. Completion: draft follows `templates/offsec-report.md` and every finding has status, boundary, precondition, reproduction, observed impact, negative control, remediation, detection, and evidence pointer.

5. **Independent review pass.** Read the draft as a reviewer trying to reject it, using `references/offsec-report-gate.md`. Produce a verdict plus fatal/major/minor issues; each issue names location, problem, why it matters, and a concrete fix. When responding to real reviewer comments, answer every comment in a table (comment, response, change made, location); never claim a change that was not made. Completion: no fatal or major issue remains open, or the draft stays unsubmitted with Open items.

6. **Gate, redact, hand off.** Redact secrets, cookies, tokens, PII, and internal URLs with placeholders; keep raw credentials out of the report. Run `report_lint.py` until exit `0`; run `evidence_manifest.py verify` until exit `0`; confirm the report says what was read vs executed and what remains untested. End with **Open items** (unverified sources, missing data, assumptions, next experiment with one intent and one expected observation). Completion: lint and manifest both exit `0`, redaction checked, Open items listed, and handoff states the artifact path.

## Pitfalls

- **HEAD is not a release.** A bug on `main` is not proof it shipped in a tag or deployed build; inspect the tagged content.
- **`UNTESTED` is not `FAILED`.** A harness that could not run on the required host proves nothing about the target.
- **Local success is not remote reachability.** Keep local lab, source-level, and live-target evidence separate.
- **No evidence pointer means lead, not finding.** A finding without `E*`, hash, `git show`, or chain pointer must not be marked `proven`.
- **A fix commit can contain the bug.** Read both parent and fix diff; a guard added in the same commit may be the fix, not the vulnerability.
- **Hash scope matters.** Whole-file hashes and excerpt hashes differ by design; state which one is recorded.
- **Manifest self-reference is a botched hash.** Never include the manifest file inside its own manifest; verify with the script rather than by eye.
- **Status words are not hedges.** Use `hypothesis` or `proven`, not "probably vulnerable" in a status line.
- **Severity is not the class name.** Severity comes from demonstrated boundary, precondition, smallest proof, blast radius, and required privilege.
- **Filler and hype fail the gate.** Words like "robust", "comprehensive", "significant", "could potentially", emoji, and score theater are rejected by `report_lint.py`.
- **Do not launder a guess through a citation.** Cite only as deep as you read; an `[ABS]` source supports only what its abstract says.
- **A duplicate is a result.** Record it and stop; do not resubmit a known CVE/advisory or fabricate novelty.

## Verification

- [ ] Authorization/scope/RoE is recorded and referenced in the report; no out-of-scope testing is claimed.
- [ ] Every `E-*` has kind, path/commit, command/context, and hash/pointer; `evidence_manifest.py verify` exits `0`.
- [ ] Every finding has a valid status, boundary, precondition, reproduction, observed impact, negative control, and evidence pointer.
- [ ] `local`, `source`, and `live` evidence are separated; `read` vs `executed` and `UNTESTED` harnesses are explicit.
- [ ] External references are verified and labelled `[FULL]` or `[ABS]`; no invented CVE, URL, quote, or number.
- [ ] Limitations and contrary/null findings are present before remediation; severity matches demonstrated impact.
- [ ] `python "$SKILL_DIR/scripts/report_lint.py" <report.md>` exits `0`.
- [ ] Secrets/PII are redacted; **Open items** lists what remains unverified and the next experiment (if any).

## References

- `references/evidence-and-status.md` — Evidence→Finding→Path chain, status model, negative control, severity discipline, manifest integrity, reference tags.
- `references/offsec-report-gate.md` — full submission gate, no-filler language contract, reviewer protocol, handoff/Open items.
- `references/offsec-context.md` — authorization/RoE, lab isolation, disclosure, privacy, security research types, standards, citation verification.
- `templates/offsec-report.md` — report skeleton to copy with `write_file`.
- `scripts/report_lint.py` — mechanical report gate; exits non-zero on filler, hedged statuses, missing sections/evidence, unresolved placeholders, or emoji.
- `scripts/evidence_manifest.py` — build/verify SHA-256 evidence manifests without self-reference.
