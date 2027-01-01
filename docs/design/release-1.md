# Scanner design: release 1, code and packages with an AI investigator

Status: **approved 2027-01-01**, including authorization review in any language and the local two-user test. Architecture and extension points: `architecture.md`. Working command name: `sqrt` (taken from the folder name).

Background: `docs/research/breach-trends.md` and `docs/research/ai-powered-attacks.md`.

## 1. Intent

An open-source security scanner that anyone can run on their own machine. It answers two questions:

- **Scan my app:** "Where could I be hacked?"
- **Check an app before I use it:** "Could this app harm me?"

Recent attacks spread through packages, build pipelines and ordinary weaknesses. Good free scanners exist, but each covers one area. They rarely check whether a package matches its source, connect small weaknesses into an attack path, or explain the result plainly.

## 2. Decisions

**Decided by the project owner**
- Open source, serving both questions above, black-box and white-box.
- "Check before use" covers repos and packages, Docker images, and desktop and mobile apps.
- Command-line tool and AI investigator are built together. The web dashboard comes later.
- Release 1 includes AI authorization review in any language and a two-user access test on a local app.

**Proposed in conversation, no objection raised**
- Order: (1) repos and packages, (2) Docker images, run-and-watch sandbox and live app testing, (3) desktop and mobile, then the dashboard.
- Scans only read files by default. Unknown apps run only by opt-in, inside a disposable virtual machine.
- No active attacks on other people's live websites.
- AI never hides findings.

Everything else here is a design choice open to correction.

## 3. Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| A. Command-line tool using existing engines | Quick and repeatable, but misses logic flaws | **Chosen, with C** |
| B. Self-hosted web dashboard | Friendlier for teams, but needs accounts, a database and job queues first | Later |
| C. AI investigator | Can find logic flaws, but costs money, varies and can be manipulated | **Chosen, with A** |

Combined rule: **fixed checks provide the repeatable baseline; AI adds to it and can never subtract from it.**

## 4. Scope of release 1

**Included**
- Targets: local folder, public GitHub repo, npm package, PyPI package.
- Fixed code rules for JavaScript/TypeScript and Python. AI review of any language, with varying accuracy.
- Two-user access test against an app the user is already running on their own computer.
- Dependency and secret checks cover whatever the engines support.
- Terminal summary, HTML report, JSON and SARIF.
- macOS and Linux.

**Not included**
- Running the target, testing anything beyond this computer, attack tests other than access control, Docker images, desktop or mobile apps.
- Dashboard, accounts, scheduled scans, automatic fixes, private registries, Windows.

The access test is release 1's only black-box feature. Wider live testing starts in release 2.

**Anti-goals: it fails if it**
- calls something "safe", or hides what it could not check;
- runs any of the target's code;
- sends code or secrets anywhere without clear consent;
- buries users in low-value alerts.

## 5. What the user sees

```
$ sqrt scan npm:some-tool
Checking some-tool 2.3.1 (before use)

RISK: HIGH   2 reasons

✗ Install script downloads and runs a remote file     CONFIRMED
  package.json:14
✗ File in the package is missing from its source      CONFIRMED
  setup.mjs
? Update check may send environment variables         AI SUSPECTED
  lib/update.js:88

Possible attack path (last step is AI suspected):
  install → setup.mjs runs → reads your keys → sends them out

Not tested: runtime behaviour; contents of 41 dependencies
Full report: ./sqrt-report/index.html
```

Commands:

```
sqrt scan ./my-app
sqrt scan github.com/owner/repo
sqrt scan npm:name[@version]
sqrt scan pypi:name[@version]
sqrt access ./my-app --url http://localhost:3000
   --mode own|vet    --ai on|off    --fail-on high    --format json|sarif|html
sqrt setup           install engines, configure AI
```

Local folders default to `own`; remote targets default to `vet`. The mode changes wording, ranking and whether the target's ignore settings are trusted. It does not change which checks run, except where stated.

Exit codes: `0` below the `--fail-on` level, `1` at or above it, `2` a scan that failed or could not complete a required check. If both `1` and `2` apply, `1` wins and the report still says INCOMPLETE.

## 6. How it works

```
target → safe fetch → fixed checks ─┬→ findings → attack paths → rating → report
                                    ├→ AI investigator → evidence check ↗
                                    └→ access map → user confirms → two-user test ↗
```

Each part has one job and a defined input and output:

| Part | Job |
|---|---|
| Fetcher | Turns a target into a read-only folder plus metadata |
| Checks | Each takes that folder and returns findings plus coverage |
| AI investigator | Reads the folder and findings, and proposes more findings |
| Evidence checker | Accepts or rejects AI proposals using fixed rules |
| Path linker | Connects findings into attack paths |
| Rater | Applies the rating rules |
| Reporters | Render one result object in each format |

The dashboard can later use the same result object.

**Language: Go.** It has built-in protection against files escaping the scan folder, does not run dependency code during builds, and ships as one file. The engines are still separate downloads, about 254 MB on an Apple Silicon Mac. See `docs/research/language-comparison.md`. **Licence: Apache-2.0.**

## 7. Safe fetching

Targets are treated as hostile.

- Download package archives directly from the registry. Never call `npm install`, `pip install` or `pip download`, which can run package code.
- Clone without submodules, large-file downloads, hooks or custom filters.
- Reject archive paths and links that point outside the folder. Limit total size, file count and nesting.
- Verify registry checksums.
- Run engines with a cleaned environment, a temporary home folder, and time and memory limits.
- In `vet` mode, ignore configuration inside the target that could silence an engine. In `own` mode, respect it and report how much was ignored.

## 8. Fixed checks

| Check | Source | Notes |
|---|---|---|
| Vulnerable and known-malicious dependencies | OSV-Scanner | Marks flaws in CISA's known-exploited list |
| Secrets | Gitleaks | Files and git history. Always redacted; never tested against live services |
| GitHub Actions | zizmor | Unsafe triggers, unpinned actions, broad permissions |
| Code flaws | Opengrep | Our own rules only. Semgrep's rules cannot be redistributed |
| Install behaviour | Built here, reusing GuardDog's rules where compatible and licensed | Install scripts, `setup.py` actions, Python `.pth` startup files, git-sourced dependencies, downloads, obfuscation |
| Package matches source | Built here | See below |
| AI tool files | Built here | `CLAUDE.md`, `.claude`, `.vscode` tasks and MCP settings that run commands or carry hidden instructions |
| Malicious behaviour | Opengrep with our rules and compatible GuardDog rules | Reading keys, wallets or other programs' memory, hidden downloads, persistence |
| Package signals | Built here | Very new release, changed publisher, missing provenance. Supporting context only |

Dependencies are checked against known-vulnerable and known-malicious lists. Their contents are not inspected in release 1, and the report says so.

**Finding dependencies.** Published packages rarely include a lock file, so the resolved list comes from Google's deps.dev service, without installing anything. A project with no lock file is reported as not checked.

**Nothing is clean by silence.** The program lists every dependency file it recognises, then confirms that the engine read each one and that lock files contain the direct npm dependencies. Anything else is reported as INCOMPLETE. Installed copies in `node_modules` are checked too, including those bundled inside npm packages.

**The engine is kept from acting for the target.** It may not contact servers named by the target, build the target, find other programs, or follow requirements files outside the target when vetting.

**Package matches source**
- Find the source commit from signed provenance, otherwise from a matching version tag.
- Identical files pass. Files that run at install time but are absent from source are high risk.
- Built or minified files often differ legitimately, so they are reported as "could not verify", not as malicious.
- With no matching commit, the whole check is reported as not completed.
- A match does not prove safety: TanStack's malicious releases came through its real pipeline.

**Engines.** `sqrt setup` downloads pinned versions and verifies checksums shipped with our release. They never update themselves. A missing or failed engine appears under "Not tested"; the scan continues and follows the exit-code rules in section 5.

## 9. AI investigator

**Purpose:** find what fixed rules miss.
- `own`: routes lacking login or ownership checks, unsafe trust assumptions, risky data flow.
- Both: possible memory bugs in C, C++ and `unsafe` Rust, always as `AI SUSPECTED`.
- `own`: required steps that the server does not enforce, such as a second login step, payment confirmation or two-person approval. Release 1 flags these; release 2 tests them live.
- `vet`: behaviour that does not match the app's stated purpose, hidden data collection, disguised code.

**How it runs**
1. It gets a file map, the fixed findings and the project description.
2. It plans, then investigates with read-only tools: list files, read a file section, search text, view findings.
3. It proposes findings with a file, line, exact quote, reasoning and what would disprove it.
4. The evidence checker confirms the quote exists at that location and the finding is well formed. Otherwise it is discarded and logged.

Passing the evidence check proves the quote is real, **not that the conclusion is right**. Such findings are labelled `AI SUSPECTED`.

**Limits**
- No shell, internet, file writing or credentials. Only the main program can contact the AI provider.
- It cannot delete, downgrade or edit fixed findings.
- Text in the target may try to manipulate it. Such text is treated as data, and obvious attempts are reported. An attacker may still persuade it to stay silent, so "AI found nothing" never lowers risk or appears as a pass.
- Each scan has a token limit, default 300,000. When reached, the partial result is kept and the report says so.

**Privacy and providers**
- AI is used once the user configures a provider. Without one, all fixed checks still work.
- Setup states that parts of the code will be sent to that provider and asks for consent. In `own` mode the first scan of each project asks again. Automated runs must pass `--ai on`.
- Detected secrets are redacted before sending. Detection is imperfect, and setup says so.
- Supports Anthropic and any OpenAI-compatible endpoint, including local models. Current API details and model choices are checked during planning.

## 9a. Authorization review and access test

**Access map.** The AI and fixed checks list each route, who appears to have access, the check found and where. It is saved as `sqrt-access.yml` for the user to correct and confirm. An OpenAPI file is used when present. Routes that could not be understood are listed, not dropped.

**Running the test** (`sqrt access`)
1. The user supplies two ordinary test accounts, A and B, through environment variables. Login steps or session tokens are described in the config file.
2. The program confirms A can read A's item. The item ID comes from A's list responses or from the config file.
3. It requests the same item as B and without login.
4. It compares content, not only status codes, so a "not found" page returned as success is not reported.

**Result**
- CONFIRMED: the user confirmed the expected rule, and B or an anonymous visitor received A's private content.
- LIKELY: the same result, but the expected rule was not confirmed.
- NOT TESTED: no suitable item, failed login or an unsupported flow.

**Safety**
- Only loopback addresses on this computer. The address is checked at connection time, and redirects elsewhere are refused.
- Read requests only by default. Creating test items or testing changes needs `--allow-writes` and a clear warning. Some apps change data on read requests too, so the tool recommends a test database.
- The AI proposes tests in a fixed format; the main program validates and sends them. Passwords, tokens and response contents are not sent to the AI.
- Rate-limited, with an action log and Ctrl-C to stop.

## 10. Findings and ratings

Each finding has an ID, title, severity, confidence, location, evidence, plain explanation, suggested fix and source check.

| Confidence | Meaning |
|---|---|
| CONFIRMED | The reported fact was directly observed, such as an install script or a known vulnerable version |
| LIKELY | A fixed rule matched, but context could change the result |
| AI SUSPECTED | AI conclusion with a verified quote |

"Confirmed" means the fact is present. Only access-test results also demonstrate that the weakness can be used.

**Rating rules**, applied in order:
1. **CRITICAL:** known-malicious package, or an install-time path from running code to sending out secrets in which every step is CONFIRMED or LIKELY.
2. **HIGH:** a confirmed or likely high-severity finding, or a known-exploited flaw.
3. **MEDIUM:** a medium finding, or any AI-suspected finding of medium severity or above.
4. **LOW:** only minor findings, or "No issues found in the checks completed".

AI alone can raise a rating no higher than MEDIUM. A suspicion proved by the access test becomes a confirmed finding with normal severity. If a required check did not complete, the rating also says **INCOMPLETE**. The engine-backed checks and install behaviour are required; package-to-source comparison, package signals and AI are not.

**Attack paths** use fixed rules to link findings that share a file, credential or step. AI may suggest a link, which is labelled as suspected.

## 11. Reports and privacy

- HTML works offline, loads nothing external and treats all target text as untrusted.
- No telemetry.
- Package names and versions go to public services (OSV, deps.dev and the package registries); setup says so. An offline mode uses a downloaded vulnerability database and disables remote targets and hosted AI.
- Temporary target files are deleted after the scan.

## 12. Testing and success

Use harmless, hand-written samples that imitate each incident's pattern. Never store live malware.

Proposed release targets:
- Detect every incident sample: TanStack-style workflow, ChainDrop-style install script, unpinned action, planted AI tool file, leaked key.
- For vulnerable and fixed versions of the same code, flag the first and not the second.
- On 100 popular npm and 100 popular PyPI packages, no more than 5% rated HIGH or above without a manually confirmed reason.
- With AI off and the same vulnerability data, repeated scans give identical findings.
- Manipulation samples never remove a finding or lower a rating.
- On sample apps in at least four languages, the access test finds every planted ownership bug and flags none of the fixed versions.
- The access test cannot be redirected to an address outside this computer.
- Tests prove that no target code runs during `sqrt scan` and nothing escapes the scan folder.
- The 22 core classes in `docs/roadmap.md` each find a vulnerable sample and ignore a fixed one. Other classes are labelled `EXPERIMENTAL`.
- AI results are measured separately for real finds, false alarms and cost. Published numbers include misses.

## 13. Build steps

1. Fetcher, result format, terminal report, and OSV-Scanner end to end.
2. Secrets, GitHub Actions and code checks.
3. Install behaviour, AI tool files and package-to-source comparison.
4. AI investigator and evidence checker.
5. Access map and two-user test.
6. Attack paths, ratings, HTML and SARIF.
7. Accuracy testing and first public release.

## 14. Left to the builder

Go libraries, internal package layout, exact rule contents, report styling, and AI prompts, within the limits above.

## 15. Later projects

- **2. Docker and live testing:** image scans, a disposable virtual machine to run and watch apps, and full attack testing of the user's own app, beyond the access test. Uses Nuclei and ZAP, with targets restricted at the network layer.
- **3. Desktop and mobile:** Android, then Windows and macOS, then iPhone with developer-supplied builds.
- **4. Dashboard:** projects, history and scheduled scans on the same core.
- **5. Deep scans:** memory fuzzing in the sandbox, AI app attack tests, and cloud and CI account checks.

Detection by release is listed in `docs/roadmap.md`.

Each gets its own design and approval.
