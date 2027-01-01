# Accuracy and Release Implementation Plan

**Goal:** published accuracy figures, a scan that works without internet, and release files that people can verify.

**Spec:** [release-1.md](../design/release-1.md) sections 8, 11 and 12, [architecture.md](../design/architecture.md) section 9, [roadmap.md](../roadmap.md).

## Constraints

- Published numbers include misses and false alarms, and say how they were measured.
- Offline means offline: with `--offline`, our code cannot reach any address, and old data is named with its age.
- Release signals are context, not proof. They are LOW unless something that protected users has disappeared.
- Nothing is released automatically. A person pushes the version tag.

## Tasks

- [ ] **1. Offline mode.** `sqrt setup --offline` downloads the OSV databases and CISA's list. `sqrt scan FOLDER --offline` uses them, and an AI only if it runs on this computer.
- [ ] **2. Release signals (E4, E6).** Very new release, new publisher, build record that disappeared, install script that appeared, name one letter away from a popular package.
- [ ] **3. EXPERIMENTAL label** on classes outside the 22 core classes, in every report format.
- [ ] **4. Core class samples.** One vulnerable and one fixed sample for each core class, run with the real program.
- [ ] **5. Popular packages.** 100 npm and 100 PyPI packages; read the reason for every HIGH.
- [ ] **6. Accuracy page.** `docs/accuracy.md`.
- [ ] **7. Release files.** A workflow that builds for macOS and Linux, with checksums and signed build records. Install instructions.
- [ ] **8. Final review** of the whole release, fixes, all suites.

## Review focus

1. Offline mode that quietly uses the network, or reports "nothing found" without data.
2. Signals that raise the rating of ordinary packages.
3. Claims in the accuracy page that the measurements do not support.
4. What an attacker could do with the release workflow.
