# Injection Tests Implementation Plan (release 2, part 1, milestone 2)

**Goal:** `sqrt test ./my-app --url URL` sends harmless attacks to a running app and proves injection flaws: database, command, template, file path, server-side requests, header and redirect.

**Architecture:** `internal/access.Route` gains `inputs` (name, place, example) and `reads_only`. `internal/attack` holds the payloads and judges as pure code: each takes a way to send one request with one input changed, and returns a verdict with evidence. It never opens a connection; `guard.AppClient` sends. `guard` gains a one-time local listener for callback tests. `cmd/sqrt` adds the `test` command, which reuses `reach` (proof and consent) from milestone 1.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) sections 5, 7, 8, 9.

## Constraints

- Standard library only. Only `guard` uses the network, and keeps every limit.
- A default run sends only GET and HEAD, plus login. Inputs in a form or JSON body are tested only on a route marked `"reads_only": true`. Bodies that can change data are not tested, also not with `--allow-changes`: that is not built.
- Attack inputs are harmless: true/false conditions, a sum, a short delay, a marker, a read of one standard file, a one-time local address. None writes, deletes, installs or runs a shell. All are listed in one file for review.
- Nothing is sent to a route that may write.
- Callback tests (B7) need the app to reach a listener on this computer. On a server they are NOT TESTED.
- CONFIRMED needs the proof in the table below, seen again in a second, separate attempt. Otherwise LIKELY. A test that finds nothing never lowers or removes another finding.
- Every input and route that could not be tested is listed with the reason.

## Classes and proof

| Class | Attack | CONFIRMED when | LIKELY when |
|---|---|---|---|
| B1 SQL (NoSQL is not built) | a true and a false condition joined with AND, and a value that errors | the true condition gives the normal answer and the false one differs, twice | a database error appears, and the conditions gave no proof |
| B2 command | a product of two random numbers, and a short sleep | the product appears twice where it was not in the input, or the delay follows the input twice | — |
| B3 template/code | the same product in `${…}`, `{{…}}` and `<%=…%>` | the product appears twice and the raw text does not | — |
| B4 XSS | a marker with `<>"'` | never (no browser) | the marker comes back unescaped where a browser would run it |
| B6 path traversal | `../` steps to a standard read-only file | a known line of that file appears | — |
| B7 SSRF | a one-time `http://127.0.0.1:PORT/ID` (local app only) | the listener is reached with that ID | the input names a URL and the answer changes with it |
| B10 header | not sent: the standard HTTP client rejects the line break this needs | — (NOT TESTED) | — |
| B12 open redirect | an outside address in redirect-shaped inputs | a 3xx answer sends the visitor there | — |

`B9` (XXE) needs an XML body. It is not built.

## Interfaces

```go
// internal/access
type Input struct { Name, Place, Example string } // place: query, path, header, cookie, form, json
// Route gains Inputs []Input and ReadsOnly bool.
func (m Map) placesFor(r Route) []Input // inputs a default run may use

// internal/attack
type Request struct { Method, Path string; Headers map[string]string; Body []byte; Kind string }
type Reply struct { Status int; Headers http.Header; Body []byte; Took time.Duration; Err error }
type Send func(ctx context.Context, r Request) Reply
type Probe struct { Class, ID, Title string; ... }
func Probes(callback *Listener) []Probe
func Run(ctx, send Send, base Request, in access.Input, probes []Probe, out model.Sink)

// internal/guard
type Listener struct { ... }
func Listen(ctx context.Context) (*Listener, error) // 127.0.0.1, random port
func (l *Listener) URL(id string) string
func (l *Listener) Seen(id string) bool
func (l *Listener) Close() error
```

## Tasks

- [x] **1. Inputs in the map.** Add `Input`, `Route.Inputs`, `Route.ReadsOnly`; check them; fill from framework packs, OpenAPI parameters and query examples. Maps from release 1 still load.
- [x] **2. Payloads and judges.** `internal/attack`: each class as data plus a judge, tested with a fake `Send` for a vulnerable app (CONFIRMED), a safe app (nothing) and an erroring app (LIKELY). Second attempt required for CONFIRMED.
- [x] **3. Local callback listener.** `guard.Listen`: 127.0.0.1, random port, one-time IDs, size and time limits, reached only from this computer. B7 uses it; NOT TESTED on a server.
- [x] **4. The `test` command.** `sqrt test --url URL --app FOLDER`; reuse `reach`; run probes on every testable input; report. **Not built:** testing inputs that a code rule suspects first, and merging a proved suspicion into one finding. `--only "METHOD /path"`. Requires `--app` in this milestone; the page crawler comes later.
- [x] **5. Prove it.** The Go sample has a vulnerable and a fixed version of B1, B4, B6, B7 and B12. Each planted flaw is found and no fixed one. README. All suites. Independent review.

## Decisions

- `sqrt test` requires `--app` for now. Finding inputs by crawling pages is a later milestone.
- A form or JSON input is skipped with a clear note unless the route is `reads_only`, because a body can change data.
- Ordering inputs a code rule already suspects first, and merging a proved suspicion with the code finding into one, are **not built**. Every input is tested and a proved injection is its own finding.
- Header injection (B10) is reported NOT TESTED, because the standard HTTP client will not send a line break in a header, and query or body placements percent-encode it. The review confirmed a real client cannot send it.
- The callback listener binds `127.0.0.1` only. A server cannot reach it, so B7 there is NOT TESTED, not LIKELY.
- The live samples are in the Go app (B1, B4, B6, B12 and the B7 callback), run vulnerable and fixed. The probes are black-box HTTP and do not depend on the app's language, unlike route discovery, so one real app proves them; the other four sample apps keep their access-test samples.

## Review result

An independent review found 1 critical, 2 important and 4 minor problems. All are fixed, each with a test that failed first:

- **Critical:** command and template injection were confirmed whenever the page merely contained the number 91. Now each run uses two random numbers and requires their product to be absent from the normal answer.
- **Important:** SQL injection now uses AND conditions and requires the true condition to match the normal answer and the false one to differ, which matches the evidence it reports.
- **Important:** header injection (B10) cannot be sent through the standard HTTP client, so it is reported NOT TESTED rather than claimed.
- **Minor:** path traversal through a path segment is no longer escaped away; the time-based command check now needs the delay on top of the app's measured normal time; and the plan and accuracy figures were corrected to match the code.

## Review focus

1. Any attack that could change or delete data, overload the app, or reach another computer.
2. A false CONFIRMED: an app that reflects input, a catch-all page, a slow app mistaken for a time delay.
3. Nothing sent to a writing route.
4. The callback listener reachable from outside this computer, or its IDs guessable.
5. A run that stops or fails but looks complete.
