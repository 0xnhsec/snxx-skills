# <Report title: finding or engagement> — <target>

**Report type:** pentest | finding | exploit PoC | source review | CTF writeup | security research
**Prepared:** YYYY-MM-DD
**Author / operator:** <name>
**Program / client:** <program, client, or event>
**Authorization / RoE:** <document ID, path, URL, or owned-lab/CTF statement>
**Scope (in):** <targets, versions, accounts, repositories>
**Scope (out):** <exclusions>
**Engagement window:** <start> – <end>
**Target versions / commits:** <tags, commits, build IDs, deployed build if known>
**Distribution / handling:** <who may receive it; retention/cleanup>

## Summary

One paragraph: what is wrong or what was assessed, where, under which version/state, and the smallest proof. No filler, no impact beyond what was demonstrated.

## Scope and Authorization

- Authorization basis: <reference to authorization/scope/RoE>.
- In-scope assets: <list>.
- Out-of-scope assets / exclusions: <list>.
- Constraints applied: <impact limits, forbidden techniques, window, cleanup>.

## Findings

### F-001 — <defect and exact location>

**Status:** hypothesis | proven | dormant | retracted | duplicate | submitted
**Severity:** critical | high | medium | low | info
**Boundary crossed:** <auth | tenant | process | network | data | host>
**Precondition:** <configuration, role, state, feature flag>
**Affected assets / versions:** <asset, tag, commit, build>
**Evidence:** E1, E2 (`sha256:...`)

#### Summary

What is wrong, where, and under which version/state?

#### Reproduction

Exact commands, request/response excerpt, fixture, or harness; host/lab; expected result and observed result. Mark any harness that could not run as `UNTESTED` with the required host.

#### Observed impact

What was actually read, changed, or executed; affected accounts/data; minimum proof. Do not claim what was not observed.

#### Negative control

Command/baseline that rules out the alternative explanation, with observed result. If impossible, write `N/A — <reason>`.

#### Remediation

Specific, actionable fix or pointer to fix commit; do not fabricate a vendor fix.

#### Detection

Telemetry, log event, or signature a defender can use; `N/A` with reason if none.

## Not Proven / Out-of-Scope Observations

Candidates that pattern-matched but were not promoted, and observations noticed outside scope. Mark them explicitly as non-findings.

| ID | Class | Location | Status | Why not promoted / next step |
|---|---|---|---|---|
| | | | | |

## Limitations

- Read vs executed:
- Local vs source vs live:
- Untested harnesses / required host:
- Coverage gaps / excluded classes:
- Evidence expiry / commit scope:
- Remaining assumptions:

## Evidence Index

| ID | Kind | Path / URL / commit | SHA-256 | Produced by |
|---|---|---|---|---|
| E1 | command log | evidence/... | sha256:... | `command` |
| E2 | capture / file | evidence/... | sha256:... | `command` |

Manifest: `evidence.sha256` (verified with `scripts/evidence_manifest.py verify`).

## Open Items

- Unverified references / sources:
- Missing data / evidence:
- Assumptions:
- Next experiment (one intent, one expected observation):
