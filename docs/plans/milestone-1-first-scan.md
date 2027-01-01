# First Working Scan Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `sqrt scan <target>` safely fetches a folder, GitHub repo, npm or PyPI package, checks its dependencies and prints an honest risk rating.

**Architecture:** One Go program. A source creates a snapshot, a check adds findings and coverage through a sink, the core rates them, and a reporter prints them. OSV-Scanner runs as a separate, checksum-verified program.

**Tech Stack:** Go 1.27.5, standard library only. OSV-Scanner 2.8.1. Public APIs: npm, PyPI, GitHub, deps.dev, CISA.

**Spec:** `docs/design/release-1.md` and `docs/design/architecture.md`

## Global Constraints

- macOS and Linux, arm64 and amd64. `go.mod` says `module sqrt` and `go 1.27`. MIT licence.
- No third-party Go modules in this milestone.
- Never run target code. Never call `npm`, `pip` or any package manager.
- Only `internal/guard` may import `net/http` or dial, except in `_test.go` files.
- Never print the word "safe" about a target. With no findings, print `No issues found in the checks completed`.
- No telemetry.
- Exit codes: `0` below `--fail-on`, `1` at or above it, `2` failed or incomplete. `1` wins over `2`.
- Automated tests use local fake servers, never the internet. Live checks are separate and listed in Task 8.

## Review Focus

1. **The target tries to silence the scanner** with `osv-scanner.toml` or `.gitignore`. In `vet` mode findings must still appear. (Task 6)
2. **Terminal control codes in a package name or advisory** must be shown harmlessly, not change the screen. (Task 7)
3. **A brand-new package version is not yet on deps.dev.** The package itself is still checked and the result says INCOMPLETE. (Task 6)
4. **A project has `package.json` but no lock file.** Say its dependencies were not checked; never report it clean. (Task 6)
5. **An archive has two files whose names differ only by case,** and macOS would overwrite one. Report it as not fully inspected. (Task 3)

## File Structure

| File | Responsibility |
|---|---|
| `cmd/sqrt/main.go` | Arguments and exit code |
| `internal/model/model.go` | Shared types |
| `internal/core/rate.go`, `scan.go` | Rating; running the stages |
| `internal/guard/guard.go` | All network access |
| `internal/source/extract.go` | Safe unpacking |
| `internal/source/{source,folder,npm,pypi,github}.go` | One target type each |
| `internal/engine/{pins,engine}.go` | Pinned engines, install and run |
| `internal/check/deps/{deps,resolve,osv,kev}.go` | Dependency check |
| `internal/report/{terminal,json}.go` | Output |

---

### Task 1: Shared types and rating

**Files:** Create `go.mod`, `LICENSE`, `.gitignore`, `internal/model/model.go`, `internal/core/rate.go`. Test `internal/core/rate_test.go`.

**Interfaces — Produces:**

```go
package model

type Level string      // "LOW" "MEDIUM" "HIGH" "CRITICAL"
type Confidence string // "CONFIRMED" "LIKELY" "AI_SUSPECTED"
type Status string     // "completed" "skipped" "failed"
type Mode string       // "own" "vet"

type Target struct{ Raw, Kind, Name, Version, Commit string } // Kind: folder github npm pypi
type Snapshot struct {
    Root    string
    Target  Target
    Notes   []string     // content that could not be fetched or unpacked
    Cleanup func() error // never nil
}
type Location struct{ File string; Line int }
type Finding struct {
    ID, Class, Title, Evidence, Why, Fix, Producer string
    Severity       Level
    Confidence     Confidence
    Location       Location
    KnownExploited bool
    Malicious      bool
}
type Coverage struct{ Part string; Status Status; Required bool; Detail string }
type ScanResult struct {
    SchemaVersion string // "1.0"
    Target        Target
    Mode          Mode
    Findings      []Finding
    Coverage      []Coverage
    Rating        Level
    Incomplete    bool
    Ignored       int
    Tools         map[string]string
}
type Sink interface {
    AddFinding(Finding)
    AddCoverage(Coverage)
    AddIgnored(n int)
}
// core
func Rate(f []model.Finding, c []model.Coverage) (rating model.Level, incomplete bool)
```

All exported fields get lower snake-case JSON tags, except `Cleanup`, which is `json:"-"`.

- [ ] **Step 1:** With the user's agreement, install Go (`brew install go`) and run `git init`. Check: `go version` prints 1.27 or later.
- [ ] **Step 2:** Write table test `TestRate`:

| Findings | Coverage | Want |
|---|---|---|
| none | completed, required | LOW, false |
| none | failed, required | LOW, true |
| none | failed, not required | LOW, false |
| MEDIUM, CONFIRMED, Malicious | completed | CRITICAL, false |
| CRITICAL, CONFIRMED | completed | HIGH, false |
| LOW, CONFIRMED, KnownExploited | completed | HIGH, false |
| CRITICAL, AI_SUSPECTED | completed | MEDIUM, false |
| MEDIUM, LIKELY | completed | MEDIUM, false |

- [ ] **Step 3:** Run `go test ./internal/core`. Expected: build failure, `undefined: Rate`.
- [ ] **Step 4:** Add the types and `Rate`. CRITICAL severity alone gives HIGH, because the design reserves a CRITICAL rating for malicious packages and proven install-time theft.
- [ ] **Step 5:** Run `go test ./internal/core`. Expected: `ok`.
- [ ] **Step 6:** Commit `feat: add result types and rating rules`.

### Task 2: Network guard

**Files:** Create `internal/guard/guard.go`, `internal/guard/testing.go`. Test `internal/guard/guard_test.go`, `internal/guard/imports_test.go`.

**Interfaces — Produces:**

```go
type Guard struct{ /* unexported */ }
func New() *Guard
func NewForTest(hosts ...string) *Guard // allows http and loopback for these host:port values
func (g *Guard) Get(ctx context.Context, url string, max int64) ([]byte, error)
func (g *Guard) Download(ctx context.Context, url string, w io.Writer, max int64) error
var ErrBlocked, ErrTooLarge, ErrNotFound error
```

`New` allows HTTPS to these hosts only: `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `api.github.com`, `codeload.github.com`, `github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com`, `api.deps.dev`, `www.cisa.gov`. Timeout 60 seconds, at most 5 redirects, User-Agent `sqrt-scanner`.

- [ ] **Step 1:** Write failing tests:
  - `TestBlocksUnknownHost`: `New().Get(ctx, "https://example.com/", 10)` is `ErrBlocked`.
  - `TestBlocksPlainHTTP`: `http://pypi.org/` is `ErrBlocked`.
  - `TestBlocksRedirectToOtherHost`: an allowed test server redirecting to `https://example.com/` gives `ErrBlocked`.
  - `TestRejectsPrivateAddresses`: unexported `checkIP(netip.Addr) error` rejects `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `::1`, `fd00::1`, `::ffff:10.0.0.1` and accepts `1.1.1.1`.
  - `TestStopsAtLimit`: an 11-byte body with `max` 10 gives `ErrTooLarge`.
  - `TestNotFound`: status 404 gives `ErrNotFound`.
  - `TestOnlyGuardUsesNetwork`: parse every non-test Go file with `go/parser`; fail if one outside `internal/guard` imports `net` or `net/http`.
- [ ] **Step 2:** Run `go test ./internal/guard`. Expected: build failure.
- [ ] **Step 3:** Implement. Check the address in `net.Dialer.Control`, after name lookup, so a changed DNS answer cannot bypass it. Recheck the host in `CheckRedirect`. Ignore proxy environment variables.
- [ ] **Step 4:** Run `go test ./internal/guard`. Expected: `ok`.
- [ ] **Step 5:** Commit `feat: add network guard`.

### Task 3: Safe unpacking

**Files:** Create `internal/source/extract.go`. Test `internal/source/extract_test.go`.

**Interfaces — Produces:**

```go
type Limits struct{ Files int; TotalBytes, FileBytes int64; Depth int }
var DefaultLimits = Limits{Files: 50_000, TotalBytes: 500 << 20, FileBytes: 100 << 20, Depth: 40}
var ErrUnsafeArchive error
func ExtractTarGz(r io.Reader, dest string, l Limits) (notes []string, err error)
func ExtractZip(r io.ReaderAt, size int64, dest string, l Limits) (notes []string, err error)
```

- [ ] **Step 1:** Write failing tests, building archives in memory. Run each case for both formats:
  - `../evil` and `/tmp/evil` give `ErrUnsafeArchive`, and nothing exists outside `dest`.
  - A symbolic link `a -> /etc`, then a file `a/x`: the link is not created, nothing is written outside `dest`, and the notes contain `link skipped: a`.
  - Exceeding each limit gives `ErrUnsafeArchive`. Use small limits, and count real unpacked bytes, not the declared size.
  - `A.txt` then `a.txt`, and `b.txt` twice: notes contain `name conflict: a.txt` and `name conflict: b.txt`. Expect this on Linux too, by comparing lowercased paths.
  - A normal file is written with mode `0600`, even if the archive marks it executable.
- [ ] **Step 2:** Run `go test ./internal/source -run Extract`. Expected: build failure.
- [ ] **Step 3:** Implement using `os.OpenRoot(dest)` for every write, with `O_CREATE|O_EXCL`. Skip links and special files. On a name conflict, keep the first file and add the note.
- [ ] **Step 4:** Run the tests again. Expected: `ok`.
- [ ] **Step 5:** Commit `feat: add safe archive extraction`.

### Task 4: Sources

**Files:** Create `internal/source/{source,folder,npm,pypi,github}.go`. Test one `_test.go` for each.

**Interfaces — Consumes:** `guard.Guard`, `ExtractTarGz`, `ExtractZip`, `model.Snapshot`.

**Produces:**

```go
type Source interface {
    Match(ref string) bool
    Acquire(ctx context.Context, ref string, g *guard.Guard) (*model.Snapshot, error)
}
type Folder struct{}
type NPM struct{ BaseURL string }           // default https://registry.npmjs.org
type PyPI struct{ BaseURL string }          // default https://pypi.org
type GitHub struct{ APIURL, ArchiveURL string } // https://api.github.com, https://codeload.github.com
func Default() []Source                     // NPM, PyPI, GitHub, Folder
func Find(ref string, all []Source) (Source, error)
func DefaultMode(kind string) model.Mode    // folder: own; others: vet
```

Remote snapshots live in `os.MkdirTemp`, and `Cleanup` deletes them. `Folder` scans in place, and its `Cleanup` does nothing.

- [ ] **Step 1:** Write failing tests against `httptest` servers:
  - `TestFind`: `npm:x`, `npm:@s/x@1.0.0`, `pypi:x@1.0`, `github.com/o/r` and `https://github.com/o/r` match their type; `./github.com/o/r` and `.` match Folder; `github.com/o/r/tree/main` and `ftp://x` return an error.
  - npm: no version uses `/<name>/latest`; `@s/x` is requested as `/@s%2Fx/latest`; the resolved version is stored in `Target.Version`.
  - npm: a wrong `dist.integrity` gives an error containing `checksum does not match`.
  - npm: names `../x`, `x?y` and `x/y` are rejected before any request.
  - PyPI: `/pypi/<name>/json` or `/pypi/<name>/<version>/json`; verifies `digests.sha256`; unpacks the source archive into `sdist/` and one wheel into `wheel/`, preferring `py3-none-any`. Each wheel not fetched adds the note `not inspected: <filename>`.
  - GitHub: reads `/repos/o/r/commits/HEAD`, stores the 40-character `sha` in `Target.Commit`, then downloads `/o/r/tar.gz/<sha>`.
  - Missing package: error `not found: npm:x`.
  - After `Cleanup`, the temporary folder is gone. When `Acquire` fails, no temporary folder remains.
- [ ] **Step 2:** Run `go test ./internal/source`. Expected: build failure.
- [ ] **Step 3:** Implement. Limit metadata to 20 MB and archives to 200 MB. Use npm's `sha512` integrity; if only `shasum` exists, verify it and add the note `weak checksum only`.
- [ ] **Step 4:** Run the tests again. Expected: `ok`.
- [ ] **Step 5:** Commit `feat: add folder, npm, PyPI and GitHub sources`.

### Task 5: Engine install and runner

**Files:** Create `internal/engine/{pins,engine}.go`. Test `internal/engine/engine_test.go`.

**Interfaces — Produces:**

```go
type Pin struct{ Name, Version, URL, SHA256 string }
func PinFor(name, goos, goarch string) (Pin, error)
type Manager struct{ Dir string; Guard *guard.Guard } // Dir: <user cache>/sqrt/engines
func (m Manager) Install(ctx context.Context, p Pin) error
type Output struct{ ExitCode int; Stdout, Stderr []byte }
func (m Manager) Run(ctx context.Context, p Pin, workdir string, args ...string) (Output, error)
var ErrNotInstalled, ErrChecksum error
```

OSV-Scanner 2.8.1 pins, from `https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_<os>_<arch>`:

| Platform | SHA-256 |
|---|---|
| darwin amd64 | `a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45` |
| darwin arm64 | `93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5` |
| linux amd64 | `57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f` |
| linux arm64 | `883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc` |

- [ ] **Step 1:** Write failing tests. Use a small shell script as the fake engine:
  - A wrong checksum on install gives `ErrChecksum` and leaves no file.
  - Changing the installed file makes `Run` return `ErrChecksum` without running it.
  - A missing engine gives `ErrNotInstalled`.
  - With `GITHUB_TOKEN=secret` set in the parent, the engine's environment contains only `PATH`, `HOME` and `TMPDIR`, and `HOME` is a temporary folder.
  - Exit code 3 is returned in `Output`, not as an error.
  - A cancelled context stops the engine and its child processes within 2 seconds.
- [ ] **Step 2:** Run `go test ./internal/engine`. Expected: build failure.
- [ ] **Step 3:** Implement. Install to a temporary name, verify, then rename. Verify the checksum before every run. Run in its own process group, limit to 5 minutes, and keep at most 50 MB of output.
- [ ] **Step 4:** Run the tests again. Expected: `ok`.
- [ ] **Step 5:** Commit `feat: add verified engine runner`.

### Task 6: Dependency check

**Files:** Create `internal/check/deps/{deps,resolve,osv,kev}.go`, and `testdata/` with a saved OSV result. Test one `_test.go` for each.

**Interfaces — Consumes:** `engine.Manager`, `guard.Guard`, `model.Sink`.

**Produces:**

```go
type Runner interface { // satisfied by engine.Manager
    Run(ctx context.Context, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}
type Check struct {
    Engine  Runner
    Guard   *guard.Guard
    DepsURL string // https://api.deps.dev
    KEVURL  string // https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
}
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error
```

**Behaviour verified with OSV-Scanner 2.8.1 on 2027-01-01:**
- Exit `0` means nothing found, `1` findings, `128` no package files. Treat anything else as failure.
- A target's `osv-scanner.toml` can hide everything. `--config <empty file>` prevents it.
- A `.gitignore` can hide a lock file. `--no-ignore` prevents it.
- Published npm packages normally have no lock file. deps.dev returns the resolved list at `/v3/systems/{npm|pypi}/packages/{name}/versions/{version}:dependencies`, with the name URL-escaped (`%40babel%2Fcore`).

**How it runs:**
- **npm and PyPI targets:** get the deps.dev list, write a CycloneDX 1.5 file named `bom.cdx.json` outside the snapshot, and run `scan source -L <file> --config <empty> --format json --output-file <out>`. Always include the target package itself.
- **Folder and GitHub targets:** run `scan source --recursive --no-ignore --config <empty> --format json --output-file <out> <root>`.
- **`own` mode:** run again without `--no-ignore` and `--config`. Report the second result, and pass the number of hidden findings to `AddIgnored`.

- [ ] **Step 1:** Write failing tests for `parseOSV(data []byte) ([]model.Finding, error)`:
  - One finding for each entry in `groups`, not for each alias.
  - `max_severity` `9.8` is CRITICAL, `7.0` HIGH, `5.3` MEDIUM, `3.1` LOW. Empty is MEDIUM, with `severity not published` in `Why`.
  - An ID starting `MAL-` sets `Malicious` and class `E2`. Others are class `E1`.
  - Confidence is CONFIRMED, and `Evidence` is `lodash 4.17.20 (GHSA-29mw-wpgm-hmr9, CVE-2020-28500)`.
- [ ] **Step 2:** Write failing tests for `Run`, with a fake `Runner` and servers:
  - `TestVetPassesAntiSilencingFlags`: a folder scan's arguments contain `--no-ignore` and `--config`.
  - `TestOwnCountsIgnored`: 3 findings, then 1, gives 1 finding and `AddIgnored(2)`.
  - `TestPackageChecksItself`: when deps.dev returns 404, the list still holds the target, and coverage is `failed`, required, with detail `dependency list not available yet`.
  - `TestMissingLockFile`: a `package.json` with dependencies, and no lock file beside it or in a parent within the target, gives `failed`, required, with detail `no lock file: <path>`. This applies even when another folder has one.
  - `TestNoDependencies`: exit 128 and no `package.json` or `pyproject.toml` gives `completed` with detail `no dependency files found`.
  - `TestEngineFailure`: exit 127 or `ErrNotInstalled` gives `failed`, required.
  - `TestKnownExploited`: a CISA entry `CVE-2020-28500` sets `KnownExploited`. If the list cannot be downloaded, coverage `known-exploited list` is `failed`, not required.
- [ ] **Step 3:** Run `go test ./internal/check/...`. Expected: build failure.
- [ ] **Step 4:** Implement. Treat a `pyproject.toml` with dependencies and no lock or requirements file like `package.json`. Limit the CISA list to 20 MB.
- [ ] **Step 5:** Run the tests again. Expected: `ok`.
- [ ] **Step 6:** Commit `feat: add dependency check`.

### Task 7: Scan pipeline, reports and command line

**Files:** Create `internal/core/scan.go`, `internal/report/{terminal,json}.go`, `cmd/sqrt/main.go`. Tests beside each.

**Interfaces — Consumes:** everything above.

**Produces:**

```go
type Check interface { // core
    Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error
}
func Scan(ctx context.Context, s *model.Snapshot, mode model.Mode, checks map[string]Check) model.ScanResult
func Terminal(w io.Writer, r model.ScanResult) error // report
func JSON(w io.Writer, r model.ScanResult) error
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int // main
```

- [ ] **Step 1:** Write failing tests for `Scan`:
  - A check that returns an error or panics gives `failed`, required coverage, and the other checks still run.
  - Each snapshot note becomes `skipped`, required coverage under the part `package contents`, so the result is INCOMPLETE. Exception: `weak checksum only` is not required.
  - Findings are sorted by malicious, known exploited, severity, then ID, so repeated scans match.
- [ ] **Step 2:** Write failing tests for reports:
  - No findings prints `RISK: LOW` and `No issues found in the checks completed`.
  - An incomplete result prints `RISK: LOW (INCOMPLETE)` and the reason.
  - A title containing `\x1b[2J` and a right-to-left override (`U+202E`) prints neither character.
  - Output always includes `Not tested: secrets, build pipelines, code flaws, install scripts, runtime behaviour`.
  - `own` mode with 2 ignored prints `2 findings hidden by this project's settings`.
  - No output contains the word `safe`.
  - JSON decodes back to an equal result and contains `"schema_version": "1.0"`.
- [ ] **Step 3:** Write failing tests for `run`:
  - Flags work before or after the target. `--mode own|vet`, `--fail-on low|medium|high|critical` (default `high`), `--format text|json` (default `text`), `--output <file>`.
  - Exit codes: LOW complete is 0; HIGH is 1; LOW incomplete is 2; HIGH incomplete is 1; MEDIUM with `--fail-on medium` is 1; an unknown flag or missing target is 2, with usage on stderr.
  - `--fail-on low` with no findings is 0.
  - `sqrt setup` lists what it will download and which services receive package names, then installs. `sqrt version` prints the version.
- [ ] **Step 4:** Run `go test ./...`. Expected: build failures in the new packages.
- [ ] **Step 5:** Implement. Replace control and text-direction characters with `�` in every value that comes from a target or advisory.
- [ ] **Step 6:** Run `go test ./...`. Expected: all `ok`.
- [ ] **Step 7:** Commit `feat: add scan command and reports`.

### Task 8: Prove it end to end

**Files:** Create `test/live_test.go` (build tag `live`), `test/testdata/{vulnerable,fixed,silenced}/`, `.github/workflows/test.yml`, `README.md`.

- [ ] **Step 1:** Create harmless samples. `vulnerable` has a lock file with `lodash` 4.17.20; `fixed` has no packages with known flaws; `silenced` is `vulnerable` plus an `osv-scanner.toml` that ignores lodash and a `.gitignore` listing the lock file.
- [ ] **Step 2:** Write live tests that run the built program:
  - `vulnerable` reports lodash, and `fixed` has no findings.
  - `silenced` with `--mode vet` reports lodash. With `--mode own` it reports that findings are hidden.
  - `npm:express@4.17.1` reports findings in `qs`.
  - `pypi:six@1.16.0` and `github.com/octocat/Hello-World` finish without exit caused by a fetch failure.
  - Scanning a package with a `preinstall` script that would create a marker file never creates the marker. Serve it from a local test registry.
- [ ] **Step 3:** Run `go build -o bin/sqrt ./cmd/sqrt && ./bin/sqrt setup && go test -tags live ./test -parallel 4 -timeout 60s`. Expected: `ok`. Advisory data changes, so check any failure against osv.dev before changing code.
- [ ] **Step 4:** Add a workflow that runs `go vet ./...`, `go test -race ./...` and a build on macOS and Linux. Pin actions to full commit IDs, and set `permissions: contents: read`. Live tests run on a schedule, not for pull requests.
- [ ] **Step 5:** Write a README covering install, one example, what is **not** tested yet, and which services receive package names (OSV, deps.dev, npm, PyPI, GitHub).
- [ ] **Step 6:** Run `go vet ./... && go test -race ./...`. Expected: all `ok`. Commit `test: add end-to-end checks and CI`.
