# Release 1 build sequence

Design: [release-1.md](../design/release-1.md), [architecture.md](../design/architecture.md). Core classes: [roadmap.md](../roadmap.md).

Release 1 has seven milestones. Each gives a working tool and gets its own detailed plan just before it is built, using what the previous one taught us.

| # | Milestone | You can then | Core classes |
|---|---|---|---|
| 1 | [First working scan](milestone-1-first-scan.md) | Scan a folder, GitHub repo, npm or PyPI package for known-vulnerable and known-malicious dependencies | E1, part of E2 |
| 2 | [Secrets, pipelines, code rules](milestone-2-secrets-pipelines-code.md) | Check the newest npm and PyPI releases, which deps.dev lists about two weeks late. Find leaked keys, unsafe GitHub Actions and risky code. Adds rule packs | B1-B3, B5-B7, D1, E5, F1-F3 |
| 3 | [Malicious packages](milestone-3-malicious-packages.md) | Spot install tricks, planted AI files, credential theft, and packages that differ from their source | E2, E3, I4, L1, L2 |
| 4 | [AI investigator](milestone-4-ai-investigator.md) | Review any language, with verified quotes. Adds AI providers and playbooks | A9, A10, review for A and B |
| 5 | [Access map and two-user test](milestone-5-access-test.md) | Prove access-control bugs on a local app. Adds framework packs | A1-A3 |
| 6 | [Attack paths and reports](milestone-6-paths-and-reports.md) | See linked risks, with HTML and SARIF output. Adds path rules | All |
| 7 | [Accuracy and release](milestone-7-accuracy-and-release.md) | Trust published accuracy figures. Adds offline mode, extension checks and signed release files | All 22 |

Milestones 2 and 3 depend only on 1. Milestone 5 needs 4. Milestone 6 needs 2 to 5.
