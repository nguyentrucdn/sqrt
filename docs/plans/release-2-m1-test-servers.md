# Test Servers Implementation Plan (release 2, part 1, milestone 1)

**Goal:** `sqrt access ./my-app --url https://staging.myapp.com` runs the two-user test on a server that the user has proved to control.

**Architecture:** `guard.AppClient` replaces `LocalClient` and is the only sender of test traffic. It is made by `guard.Local` (this computer) or `guard.Server` (a proved server), and enforces speed, totals, health and proof itself, so a test cannot skip them. `cmd/sqrt/servers.go` keeps proofs and asks the questions.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) sections 5, 6, 8 and 10.

## Constraints

- Standard library only. Only `internal/guard` uses the network. No proxy, no redirects.
- This computer: 20 requests a second, 4 at once, 20,000 in total. Server: 5, 2 and 5,000. Both: 30 minutes, answers up to 5 MB.
- Servers: https with a valid certificate. http only if every address is private, with a warning.
- The name is looked up once. If any address found is refused, the server is refused.
- Refused: this computer under another name, link-local, multicast, unspecified, reserved and tunnel ranges, and known cloud metadata addresses outside them (`100.100.100.200`, `168.63.129.16`, `fd00:ec2::254`).
- Proof: `/.well-known/sqrt-<name>.txt` holds `sqrt-proof <secret>`. Both values are random, kept in the settings folder, and made for one scheme, host and port. A made-up neighbour must not give the same answer. Checked before the run and every 5 minutes.
- No test account data goes out before the proof and the answer to the question.

## Interfaces

```go
type Address struct { URL, Name string; Local bool } // URL always has the port
func ParseAddress(s string) (Address, error)
type Proof struct { File, Secret string }
func NewProof() Proof
func (p Proof) Path() string
func (p Proof) Content() string
func Local(address string) (*AppClient, error)
func Server(ctx context.Context, address string, p Proof) (*AppClient, error) // ErrNoProof if missing
func (c *AppClient) Send(...) (AppReply, error)  // ErrStopped once the run must end
func (c *AppClient) Plain() bool                 // http to another computer
```

## Tasks

- [x] **1. Addresses and proof.** Tests: allowed and refused addresses; one lookup only; http only when private; bad certificate; proof missing, wrong, redirected, repeated by the server, or the same for a neighbour.
- [x] **2. Limits and health.** Tests: speed, number at once, total, time; slower after slow answers or status 429; stop after 10 failed connections, after many new server errors, and when the proof goes away mid-run.
- [x] **3. Access test uses them.** The probe drops its own pause and total. A stopped sender makes the result INCOMPLETE, and keeps what was proved.
- [x] **4. Command.** Instructions for the proof file; type the server's name; one question for each new local address; a second question for `--allow-writes`; `--confirm-test-server` for scripts.
- [x] **5. Prove it.** Sample shops in five languages still give 15 of 15. The two-user test passes against a proved https server. README. All suites. Independent review.

## Decisions

- Scripts that ran `sqrt access` on a local app now need `--confirm-test-server localhost`, unless someone already answered the question on that computer. This breaks version 0.1.0 scripts, on purpose: a local app can use live data.
- A failing address counts as a *new* server error only if it worked before, or the first time it is seen. Otherwise one broken page would stop the run.
- If a name leads to several computers, only the first one that holds the proof is tested.
- The time limits also count while the computer sleeps, so an old proof is never used after moving to another network. Changing network within 5 minutes, without sleep, is not noticed.
- An answer with status 429, 502, 503 or 504 is never used for comparison. The route is then not tested.

## Review result

An independent review found no critical problem, 4 important and 6 minor ones. All 10 are fixed, each with a test that failed first. The most serious: a second computer with the same name could receive a test password, and a short outage could cause a false HIGH finding. Version 0.1.0 has the second problem too.

## Review focus

1. Any way to send a test, or a password, to a computer that was not proved.
2. Proofs that a stranger could satisfy for a server they do not control.
3. Limits that can be passed by errors, parallel calls or slow answers.
4. A stopped run that looks complete.
