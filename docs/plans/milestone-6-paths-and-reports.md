# Attack Paths and Reports Implementation Plan

**Goal:** the report shows how small weaknesses join into one attack, and can be opened in a browser or sent to GitHub code scanning.

**Architecture:** Checks add facts ("this file runs at install") beside findings. `core.Connect` joins facts and findings with path rules, which are data in packs. Two new reporters read the same result: HTML and SARIF.

**Spec:** [release-1.md](../design/release-1.md) sections 10 and 11, [architecture.md](../design/architecture.md).

## Constraints

- A path rule can only join what is already there. It cannot add, remove or rate a finding.
- Only the core gives CRITICAL: a known-malicious package, or code that runs at install, reads secrets and sends them out, with no step that only the AI suspects. An outside pack cannot cause it.
- A path is as certain as its weakest step, and an AI-suspected step is named.
- HTML works offline, loads nothing, runs no script, and treats all text from the target as text.
- New fields only add to the JSON format, so its version becomes 1.1.

## Decisions

- The AI does not suggest links between findings. The design allows it but does not need it, and it would be the least certain part of the report.
- Path rules are `paths.json`, like the other pack files.
- There is no `sqrt.lock`: packs are folders on the user's computer, and nothing downloads them.

## Tasks

- [x] **1. Facts.** `model.Fact`; the install check says which files run at install and which of those use the network.
- [x] **2. Path rules.** `core.Connect`, `packs/paths/paths.json`: theft at install, download at install, workflow takeover, poisoned workflow, planted AI file, unsafe input without login.
- [x] **3. Packs in the report.** List the packs used; mark findings from outside packs.
- [x] **4. HTML.** `--format html`.
- [x] **5. SARIF.** `--format sarif`, checked against the official schema.
- [x] **6. Prove it.** Imitation of a key-stealing package rates CRITICAL; popular packages do not. README, all suites, commit.

## Review focus

1. Target text in HTML and SARIF: markup, quotes, odd file names, direction characters, huge results.
2. Paths that join unrelated things, or repeat the same story.
3. CRITICAL for a harmless package.
4. GitHub's limits on SARIF files.
