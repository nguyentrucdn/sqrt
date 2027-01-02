# Exposed Files and Debug Pages Implementation Plan (release 2, part 1, milestone 4)

**Goal:** `sqrt test` finds files and debug pages that should not be public: `.git`, `.env`, editor and OS leftovers, and runtime debug endpoints.

**Architecture:** `internal/attack.RunExposure` asks the site, from its root, for a fixed list of sensitive paths and recognises each by the file's own structure, not just a 200 answer. A catch-all site (one that answers everything) is detected with a made-up path and not flagged. The `sqrt test` command runs it once per scan, through the no-auth sender.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) section 7, rows C1 and C3 (our own checks). The sealed Nuclei engine, which would add more such checks as LIKELY, is a separate milestone because it needs operating-system isolation; it is not in this one.

## Constraints

- Standard library only; only `guard` sends. GET only. A small fixed list of paths, checked once.
- CONFIRMED needs the file's known structure, seen again, and a made-up sibling path that does NOT match. An ordinary 200 answer is never enough.
- No secret the file contains is printed. Evidence names the file and what structure matched, never its contents.

## What is checked

| Class | Path(s) | Recognised by | Severity |
|---|---|---|---|
| C3 | `/.git/config`, `/.git/HEAD` | git config sections, or `ref: refs/` | High |
| C3 | `/.env` | several `NAME=value` lines in capitals | High |
| C3 | `/.DS_Store` | the Bud1 magic bytes | Medium |
| C1 | `/debug/vars` | the expvar JSON with `memstats` and `cmdline` | Medium |

## Interfaces

```go
// internal/attack
func RunExposure(ctx context.Context, send Send) (found []model.Finding, notTested map[string]string)
```

## Tasks

- [x] **1. Exposure checks.** The table above as data plus a matcher; the catch-all guard; unit tests for a vulnerable app, a safe app and a catch-all app.
- [x] **2. Wire into the command.** `sqrt test` runs `RunExposure` once, through the no-auth sender, and adds its findings and notes.
- [x] **3. Prove it.** The Go sample serves `/.git/config` and `/debug/vars` when vulnerable and 404s when fixed. Live test. README. All suites. Independent review.

## Decisions

- Source maps are left for the Nuclei milestone: finding them needs reading a page's scripts first, which this milestone does not do.
- C5 forgotten APIs is not in this milestone; it needs the documented-versus-live route comparison, which fits better with the reports milestone.
- These checks are unauthenticated: a sensitive file readable without a login is the worst case, and that is what we test.

## Review result

An independent review found 2 minor points (loose matchers; no note on an unstable result). While fixing them I cross-checked `sqrt test` against the design and found and fixed four more problems, each with a test that failed first:

- **Safety:** the command attacked routes whose names suggest an action, such as `/logout` and `/account/delete/{id}`. It now skips them as the access test does, and names them.
- A cookie-placed input test dropped user A's session cookie; the injection tests now run with A's credentials in the base request.
- The login tests could mark a public page as private when a stranger was briefly rate-limited; the baseline is now sampled twice and a busy or error answer is not used.
- The exposed-file matchers were tightened (the .DS_Store magic is anchored, .env rejects HTML, git needs a git-specific token), and `--only` no longer runs the site-wide file checks.

## Review focus

1. A false CONFIRMED on a catch-all site, a single-page app, or a custom 404 that returns 200.
2. Any structure match loose enough to fire on an ordinary page.
3. A sensitive file's contents printed in the report or the log.
