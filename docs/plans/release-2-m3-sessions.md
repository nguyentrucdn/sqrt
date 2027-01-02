# Login and Session Tests Implementation Plan (release 2, part 1, milestone 3)

**Goal:** `sqrt test` also proves login-bypass and broken session or token checks on a running app.

**Architecture:** `internal/attack` gains `RunAuth`, which takes user A's valid credentials, a no-auth sender, and the routes, and runs per-route checks: login bypass (A4), tampered or unsigned tokens (A7), cookie settings (A7), exposed secret-shaped fields (A5 read), browser protections (C2) and error leaks (C6). The `sqrt test` command passes A's login and a raw sender. Judging reuses `differs`: a route "needs login" when user A sees a different answer from a stranger; a bad credential "works" when its answer looks like A's and unlike the stranger's.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) section 7, rows A4, A5 (read), A7, C2, C6.

## Constraints

- Standard library only; only `guard` sends. GET and HEAD only (these are read tests).
- A bad credential is CONFIRMED only when its answer looks like A's valid answer and unlike a stranger's, seen twice. A route where A and a stranger see the same answer is skipped: nothing to prove.
- Token tampering never forges a valid signature; it only removes or damages one, or sets `alg: none`.
- Cookie and secret-shape findings are LIKELY, not CONFIRMED: they are signs, not proof of a working attack.
- No passwords, tokens or private answers are printed. Evidence quotes only the nature of the flaw.

## What is tested

| Class | Test | Result |
|---|---|---|
| A4 login bypass | the route without login, but with bypass headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Forwarded-Host`) and path variants (trailing slash, dot, case) | CONFIRMED if an answer looks like A's and unlike a stranger's |
| A7 token | A's JWT with `alg:none`, with the signature removed, and with the signature changed | CONFIRMED if the app still returns A's private answer |
| A7 cookie | the session cookie's flags from login | LIKELY if a session cookie lacks HttpOnly, Secure or SameSite |
| A5 hidden | fields in A's answers shaped like a password hash, private key or long token | LIKELY |
| C2 browser | a foreign `Origin`; the reply's CORS headers | CONFIRMED only if a browser would send the login cookie from another site (`SameSite=None` and `Secure`), seen twice. Otherwise at most LIKELY. The first version also confirmed it for tokens, which was wrong |
| C2 headers | nosniff, frame protection, and HSTS on https, on one HTML page | CONFIRMED and LOW if missing twice, once for each app |
| C6 error leak | a stack trace in A's normal answer; a stack trace or internal path in the answers that the injection tests cause | LIKELY, once for each route |

**Not built, and every report says so:** an old session after logout, an expired token, and A8 forged requests. A6 attempt limits came with milestone 5.

## Interfaces

```go
// internal/attack
type Auth struct { Headers map[string]string; SetCookies []string }
func RunAuth(ctx context.Context, send Send, auth Auth, routes []access.Route) (found []model.Finding, notTested map[string]string)

// internal/probe
func LoginDetail(ctx, c, a, l) (headers map[string]string, setCookies []string, err error)
```

## Tasks

- [x] **1. Judge and route selection.** `needsLogin` (A sees a different answer from a stranger, stably) and `accepted` (a credential's answer looks like A's and unlike a stranger's, twice). Unit-tested with fake replies.
- [x] **2. Token and login-bypass checks.** A4 and A7-token, with a fake app that accepts a stripped signature.
- [x] **3. Signs: cookie flags, secret-shaped fields, CORS, error leaks.** A7-cookie, A5-read, C2, C6.
- [x] **4. Wire into the command.** `probe.LoginDetail`; the command runs `RunAuth` after the injection tests, with a no-auth sender.
- [x] **5. Prove it.** The Go sample gains vulnerable and fixed versions of login bypass, a stripped-signature token and open CORS. Live test. README. All suites. Independent review.

## Decisions

- These tests live in `internal/attack` beside the injection probes, since both plan requests and judge answers over one sender.
- A route is tested for these only when A's answer differs from a stranger's. This avoids guessing at "private" for public routes and prevents false bypass findings.
- Token tests apply only when A's credential is a JWT (three base64url parts). For another login, the report says that they were skipped.

## Review result

An independent review found 1 important and 2 minor problems, all fixed with a test that failed first:

- **Important:** the "damaged signature" token variant flipped the last base64 character, which for about 6% of signatures changes nothing once decoded. A signature-verifying app could then be wrongly flagged. The variant now flips a decoded byte, so the change is always real.
- **Minor:** cookie-flag and secret-in-answer checks no longer flag CSRF tokens, which are meant to be readable.

The reviewer confirmed the anonymous baseline sends no credentials, tampered tokens are never validly signed, CORS checks send nothing to the foreign origin, and only GET and HEAD are used.

## Review focus

1. A false CONFIRMED bypass or token flaw: a public route, a catch-all page, or an app that ignores the credential.
2. Any forged-but-valid signature, or a test that sends A's real token to another origin.
3. A bad credential counted as working when the app actually refused.
4. Cookie or secret-shape signs that are really normal (a login answer, a public key).
