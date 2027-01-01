# Malicious Packages Implementation Plan

**Goal:** `sqrt scan` spots install tricks, planted AI tool files, credential theft, and packages that differ from their source.

**Architecture:** Three new checks written in Go (`install`, `agentfiles`, `sourcematch`) and one new rule pack (`packs/behaviour-*`) run by the existing code check. They report through the same sink and run beside the others.

**Classes:** E2, E3, I4, L1, L2, with L4 and L5 where the same rules cover them.

**Spec:** [release-1.md](../design/release-1.md) sections 7 to 10, [roadmap.md](../roadmap.md).

## Constraints

- Everything in the earlier milestones still applies: nothing in the target runs, nothing is clean by silence, every rule has a vulnerable and a fixed sample, and no live malware is stored.
- A plain fact ("has an install script") is LOW. Only signs of harm are HIGH. Many good packages use install scripts.
- In `own` mode, your own install scripts and AI settings are not reported unless the command itself looks harmful.
- A match with the source does not prove a package is harmless, and the report never says so.

## Verified facts (2027-01-01)

| Question | Answer |
|---|---|
| Where is the source commit? | npm: `dist.attestations.url`, in the SLSA statement's `resolvedDependencies`. Otherwise `gitHead`, which is the publisher's own claim. PyPI: `/integrity/{name}/{version}/{file}/provenance`, in the signing certificate |
| How can files be compared cheaply? | GitHub's tree API gives each file's git hash, so the source itself is not downloaded |
| Limits | GitHub allows 60 requests an hour without login. One comparison needs one request with provenance, and a few more when searching tags |
| Do we check the signature? | No. npm and PyPI check it when a package is published. We rely on them, and say so |

## Tasks

- [x] **1. Install behaviour (E2, L5).** `internal/check/install`. npm `preinstall`, `install`, `postinstall`, an implicit `binding.gyp` build, and the same in bundled packages. Python `setup.py`, `.pth` files with code, `sitecustomize.py`. Find the files a script runs. HIGH when a command downloads and runs something, decodes hidden code or reads keys, or when a file it runs is disguised. A file that cannot be found or read is named and makes the result INCOMPLETE.
- [x] **2. AI tool files (I4).** `internal/check/agentfiles`. Hooks, MCP servers, tasks that start when a folder opens, `initializeCommand`, redirected API addresses and switched-off approvals. In instruction files: invisible characters, orders to hide things from the user, and download-and-run commands. A settings file that cannot be parsed is named.
- [x] **3. Behaviour rules (L1, L2, L4, L5, E2).** Keys, wallets, browser data or the whole environment sent out; reading another program's memory; downloaded or decoded code that is run; writing to startup or AI tool files. JavaScript, TypeScript and Python.
- [x] **4. Package matches source (E3).** `internal/check/sourcematch`. HIGH when a file or script that runs at install is missing from the source, or differs from it. Built files are counted as "could not verify". Not a required check.
- [x] **5. All wheels.** Fetch every wheel of a PyPI release within a size limit, keeping only files that differ from those already unpacked. Name the rest.
- [x] **6. Prove it.** Imitations of ChainDrop (preinstall, planted `.claude` and `.vscode` files), a `.pth` start-up file, and a package that differs from its source. Scan popular npm and PyPI packages and examine every HIGH. Update the README, run every suite, commit.

## Review focus

1. An install command written so that its file is not found: quotes, variables, `&&`, `npm run` indirection, folders, missing extensions.
2. Harmful code in a minified file, which the code rules skip.
3. Popular, harmless packages rated HIGH.
4. Settings files with comments, repeated keys, unusual encodings or names in other letter case.
5. A package that names someone else's repository as its source.

## Left for later

Release signals (very new, changed publisher, provenance that disappears) are class E6, not a core class. They move to milestone 7, where there is data to measure false alarms.
