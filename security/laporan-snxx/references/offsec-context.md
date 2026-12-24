# Offensive Security Context

This reference carries the authorization, methodology, ethics, and source-verification rules that apply before a report can be written. Load it when an engagement involves active testing, vulnerable systems, live targets, malware, human subjects, or external references.

## 1. Authorization gate (hard stop)

Before any active step, confirm and record:

1. **Scope** — named targets, domains, IP ranges, accounts, repositories, and explicit exclusions.
2. **Authorization** — signed scope/authorization note, contract, program policy, or owned-lab/CTF ownership statement.
3. **Rules of engagement** — allowed techniques, forbidden techniques, time window, emergency contact, and stop conditions.
4. **Impact limits** — no destructive actions, no real-user lockout, no data exfiltration beyond agreed proof, no persistence left behind.
5. **Evidence handling** — where credentials, tickets, screenshots, and raw artifacts are stored, who can access them, and when they are destroyed.

Stop if any is missing. A lab you own or a CTF sandbox under its published rules is acceptable; a random public host is not. "The client said it is okay in chat" is not a substitute for a scope record on high-impact actions.

Additional boundaries:

- Do not test third-party SaaS, identity providers, or cloud accounts outside the written scope.
- Use real credentials only to the minimum needed to prove a path; never dump unrelated personal data.
- Do not leave persistence, backdoors, scheduled tasks, or modified ACLs after testing; track and remove what you create.
- Do not weaponize a patch diff against an unpatched production host; validate only in the authorized lab.
- Follow responsible disclosure: vendor security page/`security.txt`/PSIRT/program; include technical description, minimal reproduction, impact, and date; allow a reasonable patch window (commonly 90 days unless the vendor sets another); coordinate broad-impact Indonesian findings with CERT/CSIRT/BSSN; never sell findings outside the official channel.

## 2. Lab isolation and reproducibility

- Use snapshot VMs, host-only/isolated networks, or disposable containers; restore between sessions.
- Test web payloads against a dedicated instance with dummy data, never production data.
- Record OS, application, dependency, patch level, tool version, parameters, seeds, timestamps, and host per run. A finding without versions cannot be reproduced.
- Save artifacts with SHA-256 and capture time; use `scripts/evidence_manifest.py`.
- Malware goes only in an isolated VM with no shared folders and a simulated/contained network; never on the working host.
- A measurement or exploit that another operator cannot repeat is not verified.

## 3. Security research types and methods

| Type | Core question | Typical method | Report artifact |
|---|---|---|---|
| Vulnerability research | Is X vulnerable to Y? | Isolated lab, version-pinned target, documented payload | Finding + minimal PoC + vendor report |
| Control effectiveness | Does control Z reduce risk? | Pre/post or A/B on incident/click/detection metrics | Measured effectiveness + recommendation |
| Phishing/social engineering | Does training/simulation reduce risk? | Scoped campaign; click-rate, report-rate, time-to-report | Trend + program recommendation |
| Threat intelligence | How does a campaign target sector X? | Telemetry/incident data + IOC clustering | Threat profile + indicators |
| Detection benchmark | How well does detector D perform? | Labelled dataset (public/synthetic) -> precision/recall/false positive | Measured evaluation |
| Malware analysis | What does sample W do? | Static/dynamic analysis in isolation | Behavior report + IOCs |
| Exploit development | Can primitive P become reliable access? | Deterministic harness, preflight, negative control | Reproducible PoC + limitations |

Define the research question so it can be answered with obtainable data: one bounded phenomenon, population/context, and measurable outcome. Choose the design before collecting data; never collect first and pick a method to fit the result.

## 4. Standards and frameworks

Pick the relevant public framework, name it in the methodology, and map findings to its IDs where it adds traceability:

- **OWASP WSTG** — web application testing categories.
- **OWASP MASVS/MASTG** — mobile application security.
- **NIST SP 800-115** — technical security testing guidance.
- **PTES** — penetration testing execution flow (pre-engagement through reporting).
- **MITRE ATT&CK** — technique taxonomy for threat/detection mapping.
- **ACM SIGSOFT Empirical Standards** — software/security empirical studies (state threat model, strong baselines, reproducibility, authorized targets).
- **CWE/CVSS** — weakness taxonomy and severity vector; severity still follows demonstrated impact, not the class name.

## 5. Privacy, human subjects, and sensitive data

- Personal data encountered during testing: do not collect or copy it into reports. State "personal data exposed (N records)" without the contents; report to the owner and delete your copy.
- Redact credentials/tokens in reports (`password=<REDACTED>`); store raw evidence only as long as needed and access-controlled.
- Employee behavior research (phishing simulations, surveys): explain purpose, make participation voluntary, report results only in aggregate by team/division, not per individual to managers. Follow applicable personal-data law (e.g. UU PDP in Indonesia).
- If an engagement involves human subjects, record consent, anonymization, and approval/ethics status before collection.

## 6. Source and citation verification

- Verify a reference (paper, advisory, CVE, vendor note) through `web_extract`, the publisher, NVD, or the vendor's official page; never cite from memory alone.
- Record title, author/publisher, year/date, URL/identifier (DOI/CVE/advisory ID), access date, and verification status.
- Tag reading depth: `[FULL]` (relevant section read) or `[ABS]` (abstract/heading only). An `[ABS]` source supports only what the abstract says.
- Check retraction/update/revision notices for papers and advisories before citing.
- A real reference cited for something it does not say is still a false citation. A source that cannot be verified stays `[UNVERIFIED]` and belongs in Open items.
- For source findings, Git history is evidence: pin commit/tag, hash content, capture blame/log/fix diff, and check duplicates/advisories/CVEs. Ancestry alone is not content; inspect `git show <tag>:<path>`.
