# Breach trends for scanner design

Research date: 2027-01-01. Goal: decide what a scanning platform should detect, from the outside (black-box) and from source code (white-box), based on how organisations were actually breached.

**How to read this.** "Confirmed" means the victim said so. Figures marked † come from search summaries of the linked source that I did not open in full. Check those before quoting them publicly. Design conclusions are my inference and are labelled as such.

## 1. Main conclusions

1. **Exploited vulnerabilities are now the top way in.** Verizon's 2026 DBIR puts them at 31% of breaches, against 13% for credential abuse† ([Verizon](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds), [SecurityWeek](https://www.securityweek.com/verizon-dbir-2026-vulnerability-exploitation-overtakes-credential-theft-as-top-breach-vector/)). Part of the credential drop is a methodology change; credentials still appear somewhere in 39% of breaches†.
2. **Periodic scanning is too slow.** Mandiant estimates mean time-to-exploit at about -7 days, meaning exploitation often precedes the patch† ([M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). Median time to full patching rose to 43 days†.
3. **Build pipelines are a front-line target.** The Trivy, Checkmarx and TanStack compromises abused GitHub Actions workflows or credentials. Many traditional scanners do not examine these.
4. **Security scanners are targets too.** Trivy and Checkmarx KICS were both used to steal customers' CI secrets in 2026.
5. **Broken access control is still OWASP's number one risk, and scanners are weak at it.** It needs knowledge of who should own what.
6. **A scanner cannot stop everything.** Binance, Stryker and Klue involved stolen access or trusted tools. The platform should say what it did not test.

## 2. What happened, and whether a scanner could have helped

The "scanner value" column is my inference.

| Incident | What is known about the cause | Scanner value |
|---|---|---|
| **W3C**, Dec 2026 | Confirmed: entry through its public Nu HTML Checker, then 32 hours of movement using SSH keys and passwords found on servers ([W3C](https://www.w3.org/blog/2026/security-incident-of-19-20-december-2026/)). | **High, if the flaw was known at the time** (not stated). Exposed-service inventory plus secret scanning. |
| **TanStack**, May 2026 | Confirmed: unsafe `pull_request_target` workflow, then cache poisoning, then publishing-token theft from runner memory. 84 malicious versions of 42 packages ([postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)). | **High, white-box.** The dangerous workflow pattern is visible in YAML. |
| **Trivy**, Mar 2026 | Earlier credential theft followed by incomplete rotation; release tags were then repointed to malware† ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), [Aqua](https://www.aquasec.com/blog/trivy-supply-chain-attack/)). | **High for users.** Flag actions not pinned to a commit. |
| **Checkmarx KICS**, Mar 2026 | Checkmarx calls the Trivy compromise the likely source of the stolen credentials† ([Checkmarx](https://checkmarx.com/blog/ongoing-security-updates/), [Wiz](https://www.wiz.io/blog/teampcp-attack-kics-github-action)). | **High for users.** Same pinning check. |
| **ChainDrop npm worm**, reported Aug 2026 | Microsoft: evidence points to stolen maintainer credentials; a `preinstall` script stole secrets and republished packages. More than 400 packages ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/)). | **High, white-box.** New install scripts and unexpected package files. |
| **Moltbook**, Feb 2026 | Wiz found no row-level security, exposing 1.5M API tokens and about 35,000 emails† ([summary](https://www.ajayk.sh/blog/vibe-coded-apps-security-2026/)). | **High, both modes.** |
| **React2Shell**, CVE-2025-55182 | Unauthenticated remote code execution, CVSS 10, exploited soon after disclosure† ([Cloudflare](https://blog.cloudflare.com/react2shell-rsc-vulnerabilities-exploitation-threat-brief/)). | **High, both modes,** if checks ship within hours. |
| **Klue**, Jun 2026 | Confirmed: a stolen GitHub token was used to insert code that collected customers' OAuth tokens. How the token was obtained is unknown ([Klue/CrowdStrike](https://klue.com/blog/crowdstrike-investigation-summary-and-security-improvements)). | **Partial.** Secret scanning and token-age checks. |
| **Google Gemini 4**, 24-25 Dec 2026 | Confirmed: an attacker "exploited a vulnerability involving an employee credential" in a standalone cloud test environment and obtained "copies of code" from Gemini 4 Hydrogen and Carbon ([SEC filing](https://www.sec.gov/Archives/edgar/data/1652044/000165204426000091/goog-20261224.htm), [Google](https://blog.google/innovation-and-ai/technology/safety-security/unauthorized-exfiltration-testing-environment/)). Theft of weights or checkpoints is **not confirmed**; neither document mentions them. | **Unknown.** The vulnerability is undisclosed. See note below. |
| **Binance**, Oct 2026, ~$6.3B | Binance says it "may involve" a compromised DevOps laptop that gave access to a service container. No full postmortem yet ([Binance](https://www.binance.com/en/support/announcement/detail/c5a8729a97ac486d963784d96c5642d7)). | **Low.** Endpoint, access and signing controls. |
| **Stryker**, Mar 2026 | Attackers used Microsoft Intune admin access to wipe devices ([Infinum roundup](https://infinum.com/blog/cybersecurity-2026-year-in-review/)). | **Low** for a code/web scanner. |

**Note on the Google incident (as of 2027-01-01).** Google reports no sign of model tampering, insider involvement, access to customer, user or training data, or access to its other models. It has not said how the credential was involved, how the intrusion was detected, who did it, or whether weights were taken ([CNBC](https://www.cnbc.com/2026/12/30/google-says-the-gemini-hack-was-material-it-hasnt-said-why.html)). Nothing I found says the attacker used AI. Online "Gemini weights" torrents are reported as fake or unverified†. Design inference: inventory test environments like production, flag long-lived or over-privileged credentials, and check who can read model files, storage buckets and registries.

**Big evidence gap:** the Hacked.com roundup gives no root cause for any of the 13 largest breaches by people affected ([Hacked.com](https://hacked.com/news/cybersecurity-year-in-review-2026/)). The table therefore favours incidents with good postmortems and is not a representative sample.

## 3. What to detect

| Priority | Risk | Black-box check | White-box check |
|---|---|---|---|
| 1 | Known exploited flaws | Fingerprint services, run safe checks | Match dependencies against OSV and CISA KEV; store the inventory so new CVEs match without a rescan |
| 1 | Exposed secrets | JavaScript bundles, source maps, `.git`, `.env` | Full git history, config files, MCP configs |
| 1 | CI/CD weaknesses | Not visible | Unsafe `pull_request_target`, unpinned actions, broad tokens, shared caches |
| 1 | Broken access control | Replay requests as two users and as anonymous | Find routes missing ownership or role checks; missing database row policies |
| 2 | Malicious packages | Not visible | New install scripts, git-sourced dependencies, files absent from source |
| 2 | Injection, SSRF, file access | Payloads plus out-of-band callbacks | Trace untrusted input to dangerous calls |
| 2 | Misconfiguration | Headers, CORS, admin panels, open storage | Terraform, Kubernetes, Dockerfiles |
| 3 | AI and agent features | Prompt injection tests | Untrusted text reaching tools; malicious `.claude` or `.vscode` startup files |

Supporting evidence:

- **OWASP Top 10:2025**, in order: Broken Access Control; Security Misconfiguration; Software Supply Chain Failures; Cryptographic Failures; Injection; Insecure Design; Authentication Failures; Software or Data Integrity Failures; Security Logging & Alerting Failures; Mishandling of Exceptional Conditions. OWASP warns its data is "largely limited to what the industry can test for in an automated fashion" ([OWASP](https://owasp.org/Top10/2025/0x00_2025-Introduction/)).
- **Secrets:** 28.65M new hardcoded secrets reached public GitHub commits in 2025, and 64% of valid secrets from 2022 were still not revoked† ([GitGuardian](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)).
- **AI-built apps:** one scan reports that 57% of reachable Supabase-backed apps (2,096 of 3,680) let anonymous visitors read at least one table†. Other scans report different rates using different samples, and most come from vendors or blogs. An anonymously readable table may also be intentional ([one roundup of methods](https://rescueengineers.ai/data/state-of-vibe-code-security/)).

## 4. Black-box and white-box together

| | Black-box | White-box |
|---|---|---|
| Strength | Shows what is reachable | Sees all code, pipelines and history |
| Weakness | Misses hidden routes and login-only areas | Many alerts that are not exploitable |
| Needs | Proof of permission, test accounts | Repository access |

**The combination is the opportunity (inference).** Use code to list every route and its expected access rule, then test those routes on the running app. A code finding confirmed live becomes high priority. An unconfirmed one stays visible, labelled "not confirmed", and is never treated as safe.

## 5. AI: useful, with limits

- **It cuts noise.** In an ISSTA 2026 study, the best agent reduced the false-positive rate on the synthetic OWASP Benchmark from over 92% to 6.3% ([arXiv 2601.22952](https://arxiv.org/abs/2601.22952)).
- **It also hides real bugs.** That same setup wrongly dismissed about 22% of true vulnerabilities. Misses were around 1-2% for SQL and command injection, but above 77% for some weak-cryptography classes. The real-world samples were only 50 alerts each.
- **Autonomous pentest tools vary widely.** On one 20-bug app, Escape found 15, PentAGI 9, Shannon 6 and Strix 1 ([Escape](https://escape.tech/blog/benchmarking-agentic-ai-pentesting-tools/)). Escape ran the test, sells the winning product, and ran each tool once, so this is weak evidence for ranking.

**Implication:** let AI rank, explain and propose tests. Require reproducible evidence to mark something "confirmed", and never let AI silently delete a finding.

## 6. Engines and licences

Licence readings from the published texts; not legal advice.

| Engine | Use | Licence | Inside a hosted product? |
|---|---|---|---|
| Nuclei + templates | Black-box checks | MIT | Yes |
| ZAP | Web crawling and testing | Apache-2.0 | Yes |
| Opengrep | Code analysis | LGPL-2.1 (per README) | Yes, with conditions; supply your own rules |
| OSV-Scanner | Dependencies | Apache-2.0 | Yes |
| Gitleaks | Secrets | MIT | Yes |
| zizmor | GitHub Actions | MIT | Yes |
| Trivy | Containers, infrastructure | Apache-2.0 | Yes; pin by digest given the 2026 compromise |
| TruffleHog | Secrets | AGPL-3.0 | Care needed if modified or distributed |
| **Semgrep's own rules** | Code rules | [Semgrep Rules License](https://semgrep.dev/legal/rules-license) | **No.** Internal business use only; not "as a service" |
| **CodeQL** | Code analysis | [GitHub terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) | **No** hosted offering; limits on private code without a paid licence |

**Implication:** the engines are largely available already. The value to build is in code-to-live correlation, access-control testing, evidence and prioritisation.

## 7. Requirements for building it safely

These are design recommendations drawn from the incidents above.

1. **Prove permission before active scans.** Use a DNS record or a file on the site, and recheck it. AWS Security Agent uses this model† ([AWS docs](https://docs.aws.amazon.com/es_es/securityagent/latest/userguide/enable-test-domain.html)). Ownership proof may not settle every legal question; I did not find authoritative legal guidance, so get advice before offering this publicly.
2. **Safe by default.** Non-destructive checks, rate limits, a stop button and an audit log. AWS's scanning guidelines call for probes that do not modify data† ([AWS](https://aws.amazon.com/blogs/security/introducing-guidelines-for-network-scanning)).
3. **Contain the scanner.** Block private and cloud-metadata addresses unless explicitly allowed, and recheck after DNS lookups and redirects.
4. **Treat scanned code as hostile.** Do not run its install or build scripts outside an isolated sandbox. Its text may also contain prompt injection, so the AI gets no secrets or unrestricted tools.
5. **Hold little.** Short-lived, read-only repository tokens; redacted secrets in reports; source deleted after scanning.
6. **Pin every engine** by digest or commit, and delay non-urgent updates.
7. **Report coverage.** List what was tested, skipped and impossible to test.

## 8. Suggested first version

Build a narrow end-to-end slice: one web app plus its GitHub repository.

1. White-box: dependencies, secrets, GitHub Actions and code rules.
2. Black-box: exposed services, known exploited flaws, leaked secrets and misconfiguration.
3. Correlation: route list from code, tested live as anonymous, user A and user B.
4. One findings list, ranked by confirmed live, then known exploited, then reachable, then severity.

Leave for later: cloud accounts, internal networks, mobile, compliance reports and autonomous exploitation.

Measure it on deliberately vulnerable apps **and** real past vulnerabilities, before and after their fix. Track missed bugs as well as false alarms.

## 9. Open gaps

- No independent benchmark found for access-control detection or for black-box scanners' false-positive rates.
- Full postmortems for Binance and W3C are still pending.
- Counts for Trivy tags and worm-affected packages differ between sources.
- Competitor pricing and market demand were not researched.
