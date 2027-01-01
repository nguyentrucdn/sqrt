# Secrets, Pipelines and Code Rules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** `sqrt scan` also finds leaked secrets, unsafe GitHub Actions and risky JavaScript, TypeScript and Python code, and checks npm releases too new for deps.dev.

**Architecture:** Three new checks, each running one pinned engine, added beside the dependency check. Code rules live in data packs built into the program. Checks run at the same time and report through the same sink.

**Tech Stack:** Go 1.27, standard library. Gitleaks 8.30.1, zizmor 1.33.1, Opengrep 2.2.0. Engines are chosen only once their release is at least 14 days old.

**Spec:** `docs/design/release-1.md`, `docs/design/architecture.md`, `docs/roadmap.md`

## Global Constraints

- Everything in milestone 1's constraints still applies.
- A target's own settings never hide findings in `vet` mode. In `own` mode, hidden findings are counted.
- A secret is never printed, stored in results or sent anywhere. Engines run with full redaction.
- Nothing is clean by silence: a file a check should have read but did not is reported.
- Only rules written for this project are included. Semgrep's own rules cannot be redistributed.
- Every rule has a vulnerable sample it finds and a fixed sample it ignores.

## Verified engine behaviour (2027-01-01)

| Engine | A hostile project can hide findings with | Prevented by |
|---|---|---|
| Gitleaks | `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` comments | `--config <ours> --gitleaks-ignore-path <empty folder> --ignore-gitleaks-allow` |
| zizmor | `zizmor.yml`, `zizmor: ignore` comments, `.gitignore` | `--no-config --no-ignores --collect=all` |
| Opengrep | `.semgrepignore`, `nosemgrep` comments, `.gitignore`, large files | `--x-ignore-semgrepignore-files --disable-nosem --no-git-ignore --max-target-bytes 0` |

- zizmor and Opengrep still mark such results `ignored` or `is_ignored`. In `vet` mode that mark must be disregarded.
- zizmor does not name a workflow it cannot parse. It prints `completed <path>` for each one it read.
- Gitleaks always skips `node_modules`, lock files and images. Opengrep always skips some minified files, and lists them.
- **`git log -p` in a hostile folder runs commands from that folder's `.git/config`.** A bare clone into a new folder, with no user or system git settings, does not.

## Review Focus

1. **A hostile folder's git settings run a command** when history is scanned. Nothing may run. (Task 3)
2. **A secret reaches the output** through a match, a file name, an error message or JSON. (Task 3)
3. **A workflow that cannot be parsed** must be named and make the result INCOMPLETE. (Task 4)
4. **Hundreds of identical findings** must not bury the serious one. (Task 2)
5. **Test and example files** contain fake keys and deliberately bad code. They must not make a project HIGH. (Tasks 3 and 5)

---

### Task 1: More engines

**Files:** Modify `internal/engine/{pins,engine}.go`, `cmd/sqrt/main.go` and tests.

**Produces:** `Pin{Name, Version, URL, SHA256, Member, BinarySHA256 string}`; `func All(goos, goarch string) ([]Pin, error)`; `Manager.RunWith(ctx, Options{Git bool}, pin, workdir, args...)`.

- [x] Failing tests: an engine inside a `.tar.gz` is verified, unpacked and verified again; a wrong archive or program checksum installs nothing; `All` returns four pins on each supported platform; with `Git: true` the engine finds `git` and nothing else, and git's user and system settings are off; `setup` installs all four and lists each with its size.
- [x] Implement, run `go test ./internal/engine ./cmd/sqrt`, commit `feat: pin gitleaks, zizmor and opengrep`.

### Task 2: Run checks together and group results

**Files:** Modify `internal/core/scan.go`, `internal/report/terminal.go`. Create `internal/check/place/place.go`.

**Produces:** `func place.IsExample(path string) bool`, true for paths with a part named `test`, `tests`, `__tests__`, `spec`, `example(s)`, `fixtures`, `testdata`, `docs`, `demo`, `mock(s)` or `sample(s)`, or a file named like `x.test.js`, `x_test.py` or `test_x.py`.

- [x] Failing tests: two checks that wait for each other both finish; results are the same in any finishing order; findings with the same ID, title, severity and confidence print once with up to 3 places and `and N more places`; a single HIGH is printed before 200 grouped MEDIUM findings.
- [x] Implement, run tests with `-race`, commit `feat: run checks together and group findings`.

### Task 3: Secrets

**Files:** Create `internal/check/secrets/{secrets,history}.go` and tests.

**Rules:** class `D1`, confidence `LIKELY`. `own`: HIGH, or MEDIUM for `generic-api-key`. `vet`: MEDIUM at most, as someone else's leaked key harms them more than you. Example paths: LOW. Evidence is the rule's description, never the match.

- [x] Failing tests: the flags above are passed; results map to the levels above; a result whose `Secret` or `Match` is not `REDACTED` is dropped from output and reported as a failure; the coverage detail says `node_modules`, lock files and images are not searched; an engine failure is `failed`, required.
- [x] Failing tests for history, `own` mode with a `.git` folder only: clone bare into a temporary folder, scan it, and report secrets no longer in the current files with the short commit ID. A hostile `.git/config` runs nothing. A missing `git` is `skipped`, not required. `vet` adds the note `git history was not searched`.
- [x] Implement, commit `feat: find leaked secrets`.

### Task 4: Build pipelines

**Files:** Create `internal/check/pipelines/pipelines.go` and tests.

**Classes:** `dangerous-triggers`, `template-injection`, `github-env`, `bot-conditions`, `insecure-commands` are F1. `excessive-permissions`, `overprovisioned-secrets`, `secrets-inherit` are F2. `cache-poisoning`, `artipacked` are F3. `unpinned-uses`, `unpinned-images` are E5. Others are F4.

**Rules:** severity follows zizmor, except E5 is at most MEDIUM, and everything in `vet` mode is at most MEDIUM. `High` confidence is CONFIRMED, otherwise LIKELY. `Informational` and `Unknown` are LOW.

- [x] Failing tests: the flags above; results marked `ignored` are kept in `vet`, and counted as ignored in `own`; a workflow without a `completed` line gives `could not read <path>`, required; no workflows gives `completed` with `no GitHub Actions found` and does not run the engine.
- [x] Implement, commit `feat: check GitHub Actions`.

### Task 5: Rule packs and code flaws

**Files:** Create `packs/packs.go` (embeds the packs), `packs/{javascript,python}/{pack.json,rules/*.yml,tests/<rule>/{vulnerable,fixed}.*}`, `internal/check/code/code.go` and tests.

**Rules to write, for each language:** SQL injection (B1), command injection (B2), code and template injection (B3), unsafe deserialization (B5), path traversal (B6), server-side request forgery (B7). Use taint tracking from web request input. Severity HIGH, confidence LIKELY; example paths LOW.

- [x] Failing test, build tag `engine`, offline: every rule finds its vulnerable sample and ignores its fixed one; every rule has both samples, a class, a plain explanation and a fix.
- [x] Failing tests: the flags above; `is_ignored` handled as in Task 4; timeouts and engine errors give `failed`, required; partly read, minified and `node_modules` files are noted but not required; no code files does not run the engine; `--pack <folder>` adds a pack, and a pack inside the target is never loaded.
- [x] Implement, commit `feat: find risky code with rule packs`.

### Task 6: New npm releases

**Files:** Create `internal/check/deps/{semver,fallback}.go` and tests.

When deps.dev lacks an npm release, read its record in the npm registry (npm installs from this, and it can differ from the `package.json` in the download), choose the newest version matching each direct dependency from `/v3/systems/npm/packages/{name}`, and use deps.dev's list for each. Coverage is `completed` with the detail `N packages checked; exact versions were estimated`, or `failed` naming any dependency without a list. PyPI releases stay INCOMPLETE.

- [x] Failing tests: ranges `^1.2.3`, `^0.2.3`, `~1.2`, `1.x`, `*`, `>=1 <2`, `1 || 2`, `1.0.0 - 2.0.0` and exact versions; pre-releases are chosen only when asked for; unusual ranges fail instead of guessing.
- [x] Implement, commit `feat: check npm releases that deps.dev does not list yet`.

### Task 7: Prove it end to end

- [x] Live tests: a project that silences all three engines still shows every planted flaw in `vet`; the same project in `own` counts them as hidden; a hostile `.git/config` leaves no marker; ordinary projects (`flask`, `express`) finish with readable output.
- [x] Update `notTested` to `install scripts, runtime behaviour`, and the README, setup text and design. Run every suite. Commit `test: add end-to-end checks for milestone 2`.
