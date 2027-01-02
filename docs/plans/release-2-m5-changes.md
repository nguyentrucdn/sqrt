# Change Tests Implementation Plan (release 2, part 1, milestone 5)

**Goal:** with `--allow-changes`, `sqrt test` proves flaws that need a request which can change data: mass assignment (A5), no limit on login attempts (A6), a required step that can be skipped (A10), and a forged webhook (H3).

**Architecture:** `internal/attack` gains `RunChanges`, run only when the user passes `--allow-changes`. Each test reads a "before" and an "after" from a `result` page named in the map, so a 200 answer alone never counts as proof. New optional map fields: `result` (per route and per flow step), `flows` (ordered steps, A10), `webhook` (H3). The `sqrt test` command gains `--allow-changes`, which `reach` already asks a second yes for.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) section 7 rows A5 (with changes), A6, A10, H3, and the "Proving a change" and "Inputs" paragraphs.

## Hard constraints (safety — a reviewer will check each)

- Standard library only. Only `internal/guard` opens a connection. GET/HEAD plus the change requests the map explicitly describes; never DELETE.
- Nothing runs without `--allow-changes`. The command already asks a second yes for it (`reach`).
- A change is CONFIRMED only when the `result` page shows the change happened (a named field or text changed, or changed more often than `allowed`), read before and after. Without a `result`, the test is NOT TESTED.
- A6 sends at most 6 wrong passwords to user B's own account, last in the run; it is never CONFIRMED, only LIKELY.
- No passwords, tokens or private answers are printed.

## Map additions

```go
// access.Route gains:
Result *Check  `json:"result,omitempty"`  // how to see whether a change happened
Webhook *Webhook `json:"webhook,omitempty"` // for H3
// access.Map gains:
Flows []Flow `json:"flows,omitempty"`      // for A10

type Check struct { Path string; Field string; Text string; Allowed int } // read Path; look for Field/Text; Allowed changes permitted (default 0/1)
type Flow struct { Name string; Steps []Step; Result Check }  // Step: Method, Path, Body
type Webhook struct { Path string; Body json.RawMessage; SignatureHeader string }
```
Validate all new fields in `Map.Check`. Maps from earlier releases still load.

## What is tested (only with --allow-changes)

| Class | Test | CONFIRMED |
|---|---|---|
| A5 mass assignment | resend a write the map marks, with an extra field such as `"role":"admin"` or `"isAdmin":true` | the `result` page shows the extra value took effect |
| A6 attempt limit | 6 logins as user B with a wrong password, spaced, last in the run | never; LIKELY if all 6 answered alike with no lockout |
| A10 skipped step | run a `flow`'s final step without the earlier ones | the flow's `result` shows it took effect |
| H3 forged webhook | POST the `webhook` body with no or a wrong signature | the `result` shows it took effect |

**Not built, and every report says so:** A8 (CSRF) needs real browser cookie rules; H1 (race) is timing-flaky; B8/B9 (upload, XXE) need file and XML handling.

**Also not built:** injection tests in the forms and JSON bodies of routes that write. `--allow-changes` runs only the four tests above, and the report names each such input as not tested.

## Tasks

- [x] **1. Map fields.** Add and validate `Check`, `Flow`, `Webhook`; `result`/`flows`/`webhook`. Old maps still load. Unit tests.
- [x] **2. The change judge.** `changed(before, after Check-reads)`: read the result page before and after, decide whether the named field/text changed (more than `allowed`). Unit-tested with fakes.
- [x] **3. The four tests.** `RunChanges`, each class, each with a vulnerable and a safe fake app.
- [x] **4. Command.** `--allow-changes` runs `RunChanges`; without it, these are listed NOT TESTED. The second consent is already in `reach`.
- [x] **5. Prove it.** The Go sample gains a mass-assignment route and a skipped-step flow, vulnerable and fixed (guarded so a default run never triggers them). Live test. README. accuracy.md. All suites. Independent review.

## Decisions

- These tests live in `internal/attack` beside the others.
- A6 uses user B, never user A, so A's account is not locked out. It is the last thing the run does.
- A change test with no `result` in the map is NOT TESTED, never a guess.

## Review focus

1. Any request that changes data running without `--allow-changes`.
2. A CONFIRMED change where the `result` did not actually move (status-only proof).
3. A6 locking out a real account, or running against user A.
4. A destructive method (DELETE) or an unintended write reaching the app.
5. Old maps failing to load after the new fields.

## Review result

An independent review found 16 points. All are fixed, and where they differ from the text above, this section is right.

**Correct results**
- A result page counts only if it answers 2xx, has the field once (or always with the same value), and shows the same value in two reads before the request. Otherwise the test is NOT TESTED, with the reason.
- A5 sends the normal body alone first, and reads the page again after it. Then it sends one extra field, the one that `result` shows: `role`, `isAdmin`, `is_admin` or `admin`. It is proved only if the field was not in the body, did not hold that value before, and holds it now. The other fields are not sent, because they could give user A rights without proving anything.
- A10 needs two steps and runs first. It is NOT TESTED if sqrt already sent an earlier step in the same run.
- A6 needs the names of both users, and refuses if they match. It compares status, text and time, stops at the first sign of a limit, and sends a form's hidden values like a normal login.
- `allowed` works only with `text`, and `becomes` only with `field`.
- A refusal that a safe app would give counts as tested in A10 (402, 403, 409, 412, 428) and H3 (401, 403, or 400 that names the signature). Any other refusal, and every refusal in A5, is NOT TESTED.

**Safety**
- The question, the help and the report say that changes stay, and what may happen to users A and B.
- DELETE is refused by the command and again by the guard.
- `--only` also selects change tests, by route or as `flow NAME`.
- Findings and notes leave out query strings.

**Second review**
- A request that the app accepted, without a visible change, is NOT TESTED in A10 and H3: an earlier run may have left the change there. **A second run without a reset cannot judge A5, A10 and H3.**
- Nothing is CONFIRMED after a refusal. A refusal with a changed page is NOT TESTED, unless `becomes` shows that it changed to something else.
- `becomes` in `result` names the expected value. Without it, a changed field in A10 or H3 is at most LIKELY. A text stays CONFIRMED.
- A5 is NOT TESTED if the normal request sets the value itself, or if the field moves to another value. It accepts true as 1, "1", "true" or "yes", and any letter case. In `{"user": {...}}` it adds the field inside. Other nested objects are named as not tried.
- After an accepted request, A10 and H3 read the page for about 4 seconds more, and stop when the change shows.
- A flow whose only skipped steps are logins is NOT TESTED.
- Hidden fields that change the request method are never sent with a login.
- The question says that the last step of each flow is really sent. The closing note names only what was sent. `sqrt access` no longer shows queries.

**Still open**
- The change tests were proved on the Go sample only.
- A clock that changes once a minute or less often can look like a change in A10 and H3, if `becomes` is missing.
- An app that answers a repeated last step with 409, without saying "already", looks like one that refuses a skipped step, if `becomes` is missing.
- A5 waits about 4 seconds for work in the background. A slower change is missed.
- Lockout messages are recognised in English only. In other languages, a changed answer makes A6 NOT TESTED.
