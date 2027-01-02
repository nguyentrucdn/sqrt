# Sealed Nuclei Implementation Plan (release 2, part 1, milestone 4, second half)

**Goal:** Run chosen Nuclei checks for exposed files and debug pages, in a way that lets Nuclei reach nothing except a filter we control. If anything is uncertain, it does not run.

**Architecture:** `internal/nuclei.Run` starts a filter in `internal/guard`, then runs the pinned Nuclei inside `internal/seal` with the filter as its target. The filter hands allowed requests to the caller's sender, which keeps the speed, limits and proof. Nuclei's output is used only to name one of our own checks and one of its own paths.

**Spec:** [release-2-live-tests.md](../design/release-2-live-tests.md) sections 4, 6, 8, 10 and 11.

## Constraints

- Standard library only; only `guard` uses the network. macOS only: on Linux the seal says "not available".
- The seal is proved before every run. No proof, no run. There is no option to run unsealed.
- Findings are LIKELY at most, class C1 or C3, and hold no text from the app or from Nuclei.
- Nuclei is optional. `engine.All` does not list it, so setup and other scans work without it.

## Interfaces

```go
// internal/engine
func Nuclei(goos, goarch string) (Pin, error)
func (m Manager) Program(p Pin) (string, error) // checks the checksum

// internal/seal
func Run(ctx context.Context, j Job) (Output, error) // errors.Is(err, ErrUnavailable): could not be sealed

// internal/guard
type SendFunc func(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (AppReply, error)
func NewFilter(ctx context.Context, allow func(path string) bool, send SendFunc) (*Filter, error)
func OpenDecoy() (*Decoy, error) // a port that the seal must block

// internal/nuclei
func Run(ctx context.Context, program string, send guard.SendFunc) (found []model.Finding, notTested map[string]Note, err error) // by check ID
```

## Tasks

- [x] **1. Pin.** Nuclei 3.11.1 for four platforms, archives checked against the published list. Unpack one named member of a .zip, with a size limit.
- [x] **2. Seal.** Deny everything by default; allow one TCP port on this computer, system libraries, the program itself and its own temporary folder. Self-test, empty home, minimal environment, time and output limits. A hostile program shows what is blocked.
- [x] **3. Filter.** GET and HEAD without a body, for paths in our checks only. Headers pass only if listed, in both directions.
- [x] **4. Checks.** 30 files from nuclei-templates v10.5.7, unchanged, with licence. A test accepts only a small grammar and rejects everything else.
- [x] **5. Runner.** Strict output parsing, a second run on a made-up base path, and a note for each check that did not get all its answers.
- [x] **6. Prove it.** A real sealed run against a vulnerable app, a fixed one and one that answers every address.

## Decisions

- The filter is stricter than the design: it passes only the paths that our checks name, so Nuclei cannot open any other page of the app, and it refuses queries.
- Titles, explanations and severities are ours, in `packs/exposed/checks.json`. They are never read from Nuclei's output.
- Checks that use `dsl` matchers or extractors are left out: the first can call functions, the second copies contents out. This also leaves out the Spring `env` check, which has a path with `;`.

## What the seal was shown to block (macOS 27.2, arm64)

A hostile program did each of these freely outside the seal, and got "operation not permitted" inside it: another local TCP port, UDP (also on the allowed port number), the system name service, listening, reading, listing or linking to files in the home folder (also through a symlink), reading `/etc/hosts`, writing outside its folder, starting another program or itself, signalling its parent or another program or group, other local ports over IPv6 (TCP and UDP), making shared memory, semaphores and message queues that outlive it, and reading its parent's arguments and environment. Connections to an outside address (TCP and DNS over UDP) were tried only inside the seal.

`(deny default)` does not cover two of these. Reading arguments and environment needs `(deny process-info*)`. Making System V objects needs the system calls themselves to be denied: `(deny ipc-sysv*)` was tried and changes nothing.

Not tested: Linux, Intel Macs, other macOS versions, IPv6 to other computers, and flaws in macOS itself. The self-test before each run covers the two ports and the home folder, not the whole list. A sealed program can still fill its own folder on the disk until the time limit.

## Review focus

1. Any way for the sealed program to reach something else, or to run when the self-test failed.
2. Any text from the app or Nuclei that reaches a finding, a note or an error.
3. Silence taken as safety: a check that did not run must be listed.

## Review result

A review found no way out of the seal to a file, a port or another program. It found these problems, which are now fixed and tested:

- **A busy, broken or closed app looked clean.** Answers 429 and 5xx no longer count, for real and for made-up addresses. If the app answers only 401 and 403, its checks are listed as not tested. If it denied nothing at first and then denies every made-up address, there is no finding, because a firewall may have started to block.
- **Two seal tests could not fail.** A new test loosens the profile rule by rule and checks that the hostile program notices each time.
- **A sealed program could leave System V objects behind.** It can no longer make them.
- **Cleaning up could fail without a word.** Locks are now removed first, without following links, and a failure is an error. Folders left by a killed sqrt are removed after 24 hours; one run may take an hour at most.
- **Notes were kept by title, and two checks shared one.** They are kept by check ID, and titles are unique.
- **Some texts and levels claimed too much.** HIGH is now only for files that hold a secret by their format. The others are MEDIUM or LOW and say "can" or "may".
- **The normal engine runner would have run Nuclei.** It now refuses.

Signal 0 to all programs at once is still accepted inside the seal, but this does not mean that others can be signalled. macOS checks each program separately: signal 0 to one other program, or to its group, is refused. Of 376 programs that accepted it outside the seal, only the sealed program itself and one that had already ended did so inside. No extra rule is needed.

Known limits:

- An app that redirects every address to a login page is still counted as tested.
- An old folder that cannot be removed is skipped without a message.
- A file in the sealed folder that has a second name is not unlocked, because the other name may be outside. If it is locked, the failure is reported.
