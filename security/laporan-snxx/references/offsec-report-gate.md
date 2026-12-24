# Offensive Security Report Gate

A finding moves through one status only. A report is ready only when every claim can be re-derived from recorded evidence.

## 1. Submission gate

- [ ] Authorization/scope/RoE recorded and referenced; no out-of-scope action claimed.
- [ ] Every `F-*` has one valid status (`hypothesis`, `proven`, `dormant`, `retracted`, `duplicate`, `submitted`); no "probably", "maybe", or "likely" in a status line.
- [ ] Every finding has an evidence pointer (`E*`, `sha256`, `git show`, `chain:`, or artifact path).
- [ ] For source findings: repository, pinned commit, release tag/build, file content hash, blame/log history, fix/duplicate check, and negative control are recorded or explicitly `N/A` with reason.
- [ ] Boundary crossed and precondition are named; local, source, and live evidence are separated.
- [ ] Reproduction commands, host/lab, expected result, and observed result are recorded.
- [ ] Negative control is executed or explicitly `N/A` with a reason.
- [ ] Impact comes from observed behavior; no "could potentially" impact inflation.
- [ ] `UNTESTED` harnesses name the required host and are never written as `FAILED`.
- [ ] Limitations appear before remediation; null/contrary findings are reported.
- [ ] External references are verified and tagged `[FULL]` or `[ABS]`; no invented CVE, URL, quote, number, or result.
- [ ] Evidence manifest verifies; hashes state whole-file vs excerpt scope.
- [ ] Secrets, tokens, cookies, and PII are redacted.
- [ ] `python scripts/report_lint.py <report.md>` exits `0`.
- [ ] Any unresolved item is listed under **Open items** and the report is not submitted yet.

## 2. Language contract (no filler)

Write:

- "present in tag `v1.2.3`, file hash `sha256:...`"
- "with one authenticated request, `/api/items?id=2` returned another tenant's record"
- "`git show <fix>:<path>` changes the check from X to Y"
- "local harness: observed; external host: not tested"
- "negative control: unpatched build accepted; patched build returned 403"

Never write:

- "It is important to note...", "It should be noted...", "In conclusion...", "To summarize..."
- "robust", "seamless", "comprehensive", "powerful", "cutting-edge", "best-in-class", "state-of-the-art"
- "could potentially", "may allow an attacker to", "significant impact", "game-changing"
- "best report in the set", "publishable as-is", "sufficient for scoring"
- emoji, medal tables, hype, or score theater in the report body. Scoring belongs in a separate assessment document.

A report gate rejects filler mechanically. It does not judge technical correctness; the evidence and reviewer pass do that.

## 3. Reviewer protocol

Read the draft as a reviewer who wants to know why it should be rejected, then say what would fix it. Check in this order because an early failure makes later polish pointless:

1. **Contribution/claim**: what is new or proven, against which prior work/expected behavior?
2. **Scope fit**: does the evidence match the authorized scope, target, and question?
3. **Validity threats and alternative explanations**: what else could produce the observation?
4. **Claims vs evidence**: including summary, impact, and conclusion; nothing may outrun the proof.
5. **Statistics/coding/reproduction reliability**: versions, seeds, sample, commands, assumptions.
6. **References**: exist, support the claim, are current enough, verified and tagged.
7. **Ethics and reproducibility**: authorization, consent/privacy, cleanup, re-run feasibility.
8. **Organisation and language**: can a stranger follow it without the author?

Output format:

- **Verdict**: reject, major revision, minor revision, or accept, with one sentence of reason.
- **Fatal / major / minor issues**: for each — location, problem, why it matters, concrete fix.
- **Strengths**: at most three, only real ones. Do not inflate the verdict to be kind and do not invent weaknesses to look rigorous.

Responding to real reviewer comments:

| Comment | Response | Change made | Location |
|---|---|---|---|
| | | | |

Answer every comment. Where the reviewer is wrong, disagree politely with evidence. Never say a change was made if it was not.

## 4. Handoff and Open items

If the report is not ready, write the next experiment as **one intent with one expected observation**. Do not send a "maybe" report to preserve a placeholder.

End every drafting turn with **Open items**:

- unverified references/sources;
- missing data or evidence;
- assumptions made;
- required host or harness still `UNTESTED`;
- the next experiment (if any) and the exact observation that would promote/demote the finding.

## 5. Output format

- **Final report**: markdown by default; follow the case/venue format when supplied. If a `pdf` skill is available and the user wants PDF, render from the final markdown.
- **Working artifacts** (draft, evidence matrix, claim table, review notes): markdown in the case workspace for fast iteration.
- **Filename**: `YYYY-MM-DD_<type>-<target>-report.md` under the project's `docs/` if it exists, otherwise the case workspace. Use descriptive names; never embed secrets in filenames.
- **Language**: write in the user's language by default; switch to the venue/program's required language when specified. Keep exact command output and identifiers unchanged.
