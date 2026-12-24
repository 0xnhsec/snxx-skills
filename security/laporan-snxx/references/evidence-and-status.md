# Evidence and Status

The report is a chain of claims and evidence. If a sentence cannot answer "which command, which file, which hash, which timestamp?", it is not a finding yet.

## 1. Evidence -> Finding -> Path

| Element | Meaning | Minimum record |
|---|---|---|
| `E-*` evidence | Raw artifact or command result | ID, kind, path/URL/commit, command, timestamp, host/lab, SHA-256 or chain hash |
| `F-*` finding | One falsifiable defect/claim | Status, location/asset, boundary, precondition, smallest proof, impact, negative control |
| `P-*` path | Ordered chain of findings/steps for an attack path | Step order, `F-*`/`E-*` pointers, preconditions, confidence, what remains inferred |

- One finding is one claim. Split unrelated defects into separate `F-*`.
- Every `proven` finding points to at least one `E-*`, a `sha256`, a `git show`, or a `chain:` hash.
- A `P-*` edge that is inferred, not observed, must be labelled `inferred` and marked `hypothesis` until validated.
- Keep `local`, `source`, and `live` evidence visibly separate. A local harness result does not prove remote reachability.

## 2. Status model

Use exactly one status per finding and never hedge inside a status line.

| Status | Required evidence | Submit? |
|---|---|---|
| `hypothesis` | source shape or observation; version/reachability/proof incomplete | no |
| `proven` | evidence + affected version/state + negative control + reproducible proof | ready |
| `dormant` | defect exists, required state absent on target | no |
| `retracted` | fix, negative control, or corrected data disproves the claim | no |
| `duplicate` | prior report, advisory, CVE, or issue exists | no |
| `submitted` | accepted into the program/venue flow | — |

Wording rules:

- Use "present in tag `v1.2.3`, content hash `sha256:...`", "fix commit `abc123` changes check X to Y", "local harness: observed; external host: not tested".
- Avoid "latest is vulnerable" without a tag/commit, "main is affected" as a release claim, "RCE" without execution/impact proof, and "blocked by EDR" as a substitute for a failed exploit test.
- A critical label with no boundary and no proof is a lead, not a finding.

## 3. Negative control

Every `proven` finding needs a negative control: a command, baseline, parent commit, previous release, patched build, or different account/tenant that shows the observed effect depends on the claimed cause. If a negative control is impossible, write `N/A` and the reason; do not omit the field.

Examples:

- Same request with a benign input returns no extra data.
- Parent commit or previous release does not contain the vulnerable check.
- Same test as an unprivileged user fails with `EACCES` while the privileged path succeeds.
- Patched build rejects the input; unpatched build accepts it.

## 4. Untested vs failed

A PowerShell, MSVC, or lab harness that could not run on the required host is `UNTESTED`, not `FAILED`. State the required host and what remains unverified. A failed exploit attempt on a live target is also not proof the target is immune unless the negative control and test coverage are recorded.

## 5. Severity discipline

Assign severity from demonstrated impact, not from the vulnerability class. Record:

- boundary crossed (authentication, authorization/tenant, process, network, data, host);
- precondition that unlocks it (configuration, role, feature flag, state);
- smallest reproducible proof;
- blast radius and required privilege;
- fix/duplicate status.

If any of these is missing, downgrade to `hypothesis` or label the impact `UNVERIFIED`.

## 6. Claim hygiene

- Separate **observation** (what was read/executed/returned), **inference** (what it implies), and **speculation** (what might be possible). Never present inference as observation.
- Never invent a reference, CVE, DOI, quotation, page number, dataset, participant, statistic, or result. Mark the hole with `[NEEDS EVIDENCE]`, `[NEEDS SOURCE]`, `[DATA NEEDED]`, or `[UNVERIFIED]` in a working draft; resolve it before handoff.
- Cite external sources only as deep as you read: tag `[FULL]` when the relevant text was read, `[ABS]` when only the abstract/heading was read. An `[ABS]` source supports only what its abstract says.
- Report null, negative, and contrary results. Do not rewrite a hypothesis to fit the data.
- Verify external references (CVE/advisory/vendor note/paper) through `web_extract`, the vendor page, NVD, or the publisher before citing; check retraction/update notices.
- Keep raw credentials, tokens, cookies, and PII out of the report; use redacted placeholders and store the raw evidence securely.

## 7. Evidence integrity

- Build the manifest with `scripts/evidence_manifest.py build <evidence-dir> --out <manifest>`; verify with `verify <manifest> --root <evidence-dir>`.
- A manifest cannot contain its own hash. The script excludes the manifest file and comments; never hand-edit a manifest to add itself.
- State whether a hash covers the whole file or an excerpt: `git show <commit>:<path> | sha256sum` hashes the file, while hashing a sliced excerpt gives a different digest by design.
- Archived artifacts must belong to the run they claim. A copied report from an earlier run is stale evidence, not proof of the current run; exclude volatile logs or say they are excluded.
- Nondeterministic artifacts (random nonces, timestamps, durations, paths) differ across runs; state that and put stability on assertions/counts rather than byte-identical bytes.
- For a reviewer without shell access, paste the relevant content inline with hash, path, command, and one line stating what it proves.
