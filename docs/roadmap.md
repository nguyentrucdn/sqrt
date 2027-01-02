# Exploit inventory and detection roadmap

Date: 2027-01-02. Release 1 is built, and so is most of part 1 of release 2, the tests on a running app. **The rest of release 2, and releases 3 to 5, are plans.** Measured results are in [accuracy.md](accuracy.md).

Individual exploits cannot all be listed, because new ones appear daily. This inventory lists **76 classes** of weakness and malicious behaviour. Published flaws in dependencies are handled by updating the OSV and CISA data, not by editing this list.

## How to read it

- **Flag:** the first release that can report the class, as `LIKELY` or `AI SUSPECTED`, or as a directly observed fact.
- **Confirm:** the first release with a method that can confirm it in suitable cases. `—` means no reliable automatic confirmation is planned. `Later` means that we want it, but no release is chosen yet.
- **A release number means a method exists, not that every case is found.** Accuracy must be measured for each class before we claim support.
- Fixed code rules start with JavaScript/TypeScript and Python. In other languages, release 1 relies on AI review, so flags are less reliable.

Releases: **1** code and packages, **2** running apps and Docker, **3** desktop and mobile, **4** dashboard, **5** deep scans, AI apps and cloud.

## What attackers exploited in 2026

CISA added 399 flaws to its exploited list in 2026, and 390 include a weakness type ([CISA data](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), version 2026.12.31, my grouping). One flaw can count in several groups.

| Group | Flaws | Share |
|---|---|---|
| Login and access control | 80 | 21% |
| Command or code injection | 59 | 15% |
| Memory safety | 50 | 13% |
| Path traversal and file handling | 38 | 10% |
| Unsafe deserialization | 18 | 5% |
| Server-side request forgery | 16 | 4% |
| SQL injection | 13 | 3% |
| Cross-site scripting | 8 | 2% |
| Embedded malicious code | 4 | 1% |

This supports putting access control and injection first. The list leans towards widely used commercial products and network devices, so it is not a picture of typical small apps. Package malware is also under-represented because it rarely gets this kind of entry.

## Inventory

### A. Access and identity

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| A1 | Viewing or changing another user's data (BOLA/IDOR) | Access map, then two-user test | 1 | 1 | CWE-639, CWE-862, CWE-863, CWE-284, A01, API1 |
| A2 | Ordinary users reaching admin functions | Access map, then test with a low-privilege account | 1 | 1 | CWE-269, CWE-862, CWE-863, A01, API5 |
| A3 | Important function with no login | Access map, then anonymous request | 1 | 1 | CWE-306, A07, API2 |
| A4 | Login bypass through another path | AI review; live checks of alternative routes | 1 | 2 | CWE-287, CWE-288, CWE-290, A07, API2 |
| A5 | Hidden fields exposed or changeable (mass assignment) | Code rules and AI; live field tests | 1 | 2 | CWE-915, CWE-200, A01, API3 |
| A6 | Weak or default passwords, no attempt limits | Config checks; small, capped test on the user's own accounts | 1 | — | CWE-521, CWE-798, CWE-1392, CWE-307, A07, API2 |
| A7 | Session and token flaws (JWT, OAuth, session reuse) | Code rules and AI; live token tests | 1 | 2 | CWE-384, CWE-613, CWE-347, A07 |
| A8 | Cross-site request forgery | Code rules; live test | 1 | Later | CWE-352, A01 |
| A9 | Missing database row rules (e.g. Supabase) | Read policy files; anonymous and two-user tests | 1 | Later | CWE-862, CWE-284, A01 |
| A10 | Skipping a required step or approval (second login step, payment confirmation, two-person approval) | Map the steps; try the final action without them, or create and approve from one account | 1 | 2 | CWE-304, CWE-841, CWE-288, A06, A07, API2, API6 |

### B. Injection and unsafe input

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| B1 | SQL and NoSQL injection | Trace input to queries; live test for SQL only | 1 | 2 | CWE-89, CWE-943, A05 |
| B2 | Operating system command injection | Trace input to commands; live test | 1 | 2 | CWE-78, CWE-77, A05 |
| B3 | Code and template injection | Trace input to code evaluation; live test | 1 | 2 | CWE-94, CWE-95, CWE-1336, A05 |
| B4 | Cross-site scripting | Code rules; browser test | 1 | Later | CWE-79, A05 |
| B5 | Unsafe deserialization | Code rules; known-flaw match; safe live probe | 1 | Later | CWE-502, A08 |
| B6 | Path traversal and file inclusion | Trace input to file access; live test | 1 | 2 | CWE-22, CWE-73, CWE-98, CWE-59, A01, A05 |
| B7 | Server-side request forgery | Trace input to web requests; callback test | 1 | 2 | CWE-918, A01, API7 |
| B8 | Dangerous file upload | Code rules; harmless upload test | 1 | Later | CWE-434, A06 |
| B9 | XML external entities | Parser settings; callback test | 1 | Later | CWE-611, A02 |
| B10 | LDAP, header, log and other injection | Code rules; some live tests | 1 | Later | CWE-90, CWE-113, CWE-117, CWE-20, CWE-116, A05 |
| B11 | Prototype pollution | JavaScript rules; live test | 1 | Later | CWE-1321, A05 |
| B12 | Open redirect | Code rules; live test | 1 | 2 | CWE-601, A01 |

### C. Web, protocol and configuration

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| C1 | Debug pages, exposed admin panels, unsafe defaults | Config files; live checks | 1 | 2 | CWE-16, CWE-489, CWE-1188, CWE-693, A02, API8 |
| C2 | Permissive CORS and missing browser protections | Config files; response headers | 1 | 2 | CWE-942, CWE-1021, CWE-693, A02, API8 |
| C3 | Exposed files: .git, .env, backups, source maps | Live checks. Source maps are not built yet | 2 | 2 | CWE-200, CWE-538, CWE-552, A02 |
| C4 | Request smuggling and cache poisoning | Carefully limited live tests | Later | Later | CWE-444, CWE-525, A02 |
| C5 | Forgotten APIs, old versions, test environments | Compare code routes, documents and live routes | 1 | — | CWE-1059, A02, API9 |
| C6 | Information leaks in errors and responses | Code rules; live tests | 1 | — | CWE-209, CWE-200, A10 |
| C7 | Resource exhaustion and slow patterns | Find missing limits. No denial-of-service attacks | 1 | — | CWE-400, CWE-770, CWE-1333, API4 |
| C8 | Failing open and poor error handling | AI review; limited live tests | 1 | Later | CWE-636, CWE-703, CWE-755, A10 |
| C9 | Missing security logs and alerts | Look for logging at key actions | 1 | — | CWE-778, A09, CICD-SEC-10 |

### D. Secrets and cryptography

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| D1 | Secrets in code, history, images or apps | Pattern search. Presence confirmed, never used to log in | 1 | 1 | CWE-798, CWE-312, CWE-540, A04, CICD-SEC-6, M1 |
| D2 | Weak or misused encryption and randomness | Code rules | 1 | — | CWE-327, CWE-328, CWE-330, CWE-916, A04, M10 |
| D3 | Missing signature or certificate checks | Code rules; interception test | 1 | Later | CWE-295, CWE-347, CWE-345, A04, A08, M5 |
| D4 | Sensitive data sent or stored unprotected | Code rules; traffic and storage checks | 1 | Later | CWE-319, CWE-311, A04, M5, M9 |

### E. Software supply chain

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| E1 | Dependencies with known flaws | OSV and CISA exploited list. Affected version confirmed | 1 | 1 | CWE-1395, A03, CICD-SEC-3, M2 |
| E2 | Malicious package or install script | Install rules, known-malware list; sandbox behaviour | 1 | 2 | CWE-506, A03, CICD-SEC-3, LLM04, ASI04 |
| E3 | Package does not match its source | Compare package with source | 1 | 1 | CWE-494, CWE-345, A08, CICD-SEC-9 |
| E4 | Lookalike names and dependency confusion | Name similarity and registry checks | 1 | — | CWE-427, CWE-1357, A03, CICD-SEC-3 |
| E5 | Repointed tags and unpinned tools | Check pins in build files | 1 | 1 | CWE-829, CWE-1357, A03, A08, CICD-SEC-9, CICD-SEC-8 |
| E6 | Hijacked maintainer or build, still validly signed | Unusual release signals; sandbox behaviour. Often missed | 1 | — | CWE-506, A03, CICD-SEC-9 |

### F. Build pipelines

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| F1 | Untrusted code run with trusted access | Workflow rules | 1 | — | CWE-829, CWE-94, A08, CICD-SEC-4, CICD-SEC-1 |
| F2 | Excessive pipeline permissions | Workflow rules | 1 | 1 | CWE-250, CWE-269, A01, CICD-SEC-2, CICD-SEC-5 |
| F3 | Poisoned caches and artifacts | Workflow rules | 1 | — | CWE-345, CWE-349, A08, CICD-SEC-4, CICD-SEC-9 |
| F4 | Insecure build servers and missing review rules | Needs access to GitHub or CI settings | 5 | 5 | CWE-16, A02, CICD-SEC-1, CICD-SEC-7 |

### G. Memory safety

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| G1 | Buffer overflow and out-of-bounds access | Known flaws and AI first; fuzzing proves | 1 | 5 | CWE-787, CWE-125, CWE-121, CWE-122, CWE-119 |
| G2 | Use after free and double free | Known flaws and AI first; fuzzing proves | 1 | 5 | CWE-416, CWE-415 |
| G3 | Number overflow and type confusion | Known flaws and AI first; fuzzing proves | 1 | 5 | CWE-190, CWE-843 |
| G4 | Missing binary protections | Inspect compiled programs | 2 | 2 | CWE-693, CWE-1191, M7 |

### H. Logic and timing

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| H1 | Race conditions, such as spending a balance twice | AI review; opt-in parallel test | 1 | Later | CWE-362, CWE-367, A06 |
| H2 | Business rule abuse (prices, coupons, workflow) | AI review; user-described rules | 1 | 5 | CWE-840, CWE-841, A06, API6 |
| H3 | Blind trust in other services and webhooks | Code rules and AI; forged webhook test | 1 | 2 | CWE-345, CWE-346, A08, API10 |

### I. AI apps and agents

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| I1 | Prompt injection and goal hijack | Trace untrusted text into prompts; live test | 1 | 5 | CWE-1427, LLM01, ASI01 |
| I2 | Agents with too much power | Review tools, keys and approvals | 1 | 5 | CWE-250, LLM03, ASI02, ASI03 |
| I3 | Unsafe use of AI output, including running code | Trace output to dangerous code; live test | 1 | 5 | CWE-94, CWE-79, LLM10, ASI05 |
| I4 | Tampered agent files, tools and MCP servers | AI tool file checks | 1 | 1 | CWE-506, LLM04, ASI04 |
| I5 | Secrets or private context leaking | Code review; live test | 1 | 5 | CWE-200, LLM02, LLM08 |
| I6 | Poisoned memory, search data or models | Check who can write to data sources; live test | 1 | 5 | CWE-345, LLM05, LLM09, ASI06 |
| I7 | Exposed AI servers and unlimited spending | Config review; live checks | 1 | Later | CWE-306, CWE-770, LLM06 |
| I8 | Unsafe links between agents, cascading failures | Design review by AI; limited live tests | 5 | — | CWE-346, ASI07, ASI08, ASI10 |
| I9 | Misinformation and excessive human trust | Mostly outside a scanner's ability. Missing approval steps only | 5 | — | LLM07, ASI09 |

### J. Containers, cloud and infrastructure

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| J1 | Vulnerable operating system packages in images | Image scan. Affected version confirmed | 2 | 2 | CWE-1395, A03 |
| J2 | Root, privileged or escape-prone containers | Dockerfile and Kubernetes checks | 2 | 2 | CWE-250, CWE-269, A02 |
| J3 | Unsafe infrastructure code | Terraform and Kubernetes checks | 2 | 2 | CWE-284, CWE-732, A02 |
| J4 | Public storage, excessive cloud permissions, open metadata | Read-only cloud account access | 5 | 5 | CWE-284, CWE-732, CWE-269, A01, A02 |

### K. Desktop and mobile apps

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| K1 | Excessive permissions and privacy leaks | Compare permissions with purpose; watch traffic | 3 | 3 | CWE-250, CWE-359, M6 |
| K2 | Insecure storage on the device | App inspection; sandbox check | 3 | 3 | CWE-312, CWE-922, M9 |
| K3 | Exposed app components and unsafe links | App manifest and code checks | 3 | 3 | CWE-926, CWE-939, M4, M8 |
| K4 | Weak app login or server-side trust | App inspection plus server tests | 3 | 3 | CWE-287, CWE-602, M3 |
| K5 | Unsafe updates and unsigned programs | Signature and updater checks | 3 | 3 | CWE-494, CWE-347, M2 |
| K6 | Library hijacking and local privilege escalation | Path, service and permission checks | 3 | 3 | CWE-427, CWE-426, CWE-269 |

### L. Malicious behaviour (checking before use)

| ID | Exploit class | How we look for it | Flag | Confirm | Mapped to |
|---|---|---|---|---|---|
| L1 | Stealing keys, passwords, wallets or browser data | Code rules; planted fake keys in sandbox | 1 | 2 | CWE-506, CWE-522 |
| L2 | Reading other programs' memory | Code rules; sandbox behaviour | 1 | 2 | CWE-506 |
| L3 | Backdoors and hidden remote control | Code rules and AI; sandbox traffic | 1 | 2 | CWE-506, CWE-912 |
| L4 | Surviving restarts or spreading to other projects | Code rules; sandbox behaviour | 1 | 2 | CWE-506, CWE-509 |
| L5 | Disguised code and delayed or targeted triggers | Obfuscation rules and AI. Can evade a sandbox | 1 | — | CWE-506, CWE-511 |

## What we do not plan to detect

| Area | Why |
|---|---|
| Undisclosed flaws in closed software or hardware | No source, signature or test exists. Fuzzing may find some |
| CPU and hardware side channels | Needs specialised laboratory testing |
| Phishing, deepfakes and phone scams | Targets people, not the app |
| Stolen valid accounts and insiders | Needs live activity monitoring |
| Attacks in progress | Needs runtime detection, a different product |
| Denial-of-service capacity | Testing it safely could still cause outages |
| Smart contracts, firmware and industrial systems | Possible specialised extensions, not planned |

## Roadmap by detection ability

Totals are cumulative and count classes, **not the share of real bugs found**.

| Release | Adds | Classes flagged | Classes confirmable |
|---|---|---|---|
| **1. Trust the code** | Secrets, dependencies, packages, pipelines, AI review, two-user access test | 60 of 76 | 9 |
| **2. Test it running** | Live injection, login and configuration tests; Docker; sealed sandbox; binary protection checks | 65 of 76 | 32 |
| **3. Apps on devices** | Android, then Windows and macOS, then iPhone | 71 of 76 | 38 |
| **4. The platform** | Dashboard, schedules, alerts. No new classes, but faster notice of new flaws | 71 of 76 | 38 |
| **5. Deep scans** | Memory fuzzing, AI app attack tests, cloud and CI account checks | 75 of 76 | 49 |

**What changed on 2027-01-02.** Most of part 1 of release 2, the tests on a running app, is built. Not built yet: C5 on a running app, source maps (C3), NoSQL (B1), expired tokens and old sessions after logout (A7), and injection into requests that change data. The full list is in the [design](design/release-2-live-tests.md#13-not-built). These classes were planned for release 2 and are now `Later`, because a safe and general proof does not exist yet or needs more work: A8, A9, B4, B5, B8, B9, B10, B11, C4, C8, D3, D4, H1, I7. A6, C5 and C6 can be flagged, but not proved: an error that shows internal details is a sign, and a person must judge it. The reasons are in the [design](design/release-2-live-tests.md). Docker images and the sealed sandbox, parts 2 and 3 of release 2, are still plans.

**Release 1 core set.** Touching 60 classes does not mean doing 60 well. These 22 must pass the support test below before release; the other 38 ship labelled `EXPERIMENTAL`:

- **Access:** A1, A2, A3, A9, A10
- **Injection and input:** B1, B2, B3, B5, B6, B7
- **Secrets:** D1
- **Supply chain:** E1, E2, E3, E5
- **Pipelines:** F1, F2, F3
- **AI tool files:** I4
- **Malicious behaviour:** L1, L2

**Order within release 2:** live access and injection tests, configuration checks, Docker images, sealed sandbox, then sandbox behaviour checks.

**Release 5 can move earlier.** Fuzzing depends on the release 2 sandbox, not the dashboard. AI app tests depend only on release 2 live testing. Either could come before release 3 if users want it more.

## When a class counts as supported

1. It has at least one vulnerable sample that is found and one fixed sample that is ignored.
2. It is tested on real past flaws where suitable open-source examples exist.
3. Missed bugs and false alarms are published for each class and language.
4. The report says `NOT TESTED` when a check did not apply or could not run.

## Coverage check

A script confirmed that every item in these lists maps to at least one class:

- CWE Top 25 (2026): 25 of 25
- OWASP Top 10:2025: 10 of 10
- OWASP API Top 10 (2023): 10 of 10
- OWASP CI/CD Top 10: 10 of 10
- OWASP LLM Top 10 (2026): 10 of 10
- OWASP Agentic Top 10 (2026): 10 of 10
- OWASP Mobile Top 10 (2024)*: 10 of 10

\* The mobile list could not be read at its source, so its item numbers come from memory and need checking before release 3. Mapping an item does not mean it is fully covered. For example, misinformation (LLM07) is mapped but mostly outside a scanner's ability.

Sources: [CWE Top 25](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html), [OWASP Top 10](https://owasp.org/Top10/2025/0x00_2025-Introduction/), [API](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), [CI/CD](https://owasp.org/www-project-top-10-ci-cd-security-risks/), [LLM](https://genai.owasp.org/top-10-for-llm-applications-2026/), [Agentic](https://genai.owasp.org/top-10-for-agentic-applications-2026/).
