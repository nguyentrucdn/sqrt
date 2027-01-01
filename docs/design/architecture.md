# High-level design and extension points

Date: 2027-01-01. Behaviour for release 1 is defined in `release-1.md`. This document covers structure, and how the platform grows without rewriting the core.

## 1. Principles

1. **Small core, replaceable parts.** The core knows about targets, facts and findings. It knows nothing about npm, Docker or Android.
2. **One result format.** Every check writes it; every report and the later dashboard read it.
3. **Nothing hides risk.** Extensions may add findings. Only the core rates them, and none can remove another's.
4. **Prefer data to code.** A rule file is easier to review and safer than a plugin program.
5. **Build an extension point when something uses it.** Later ones are described here but not built early.

## 2. Overview

```
        Command line (R1)      CI (R1)      Dashboard (R4)
                 └───────────────┼───────────────┘
                                 ▼
┌──────────────────────── Scan core ─────────────────────────┐
│ 1 Acquire → 2 Inspect → 3 Investigate → 4 Probe            │
│                 → 5 Connect → 6 Rate → 7 Report            │
│                                                            │
│ Policy guard: consent, limits, allowed addresses, redaction│
└───┬──────────┬───────────┬───────────┬──────────┬──────────┘
    ▼          ▼           ▼           ▼          ▼
 Sources     Checks    AI providers  Probes    Reporters
 folder      engines   Anthropic     access    terminal
 GitHub      built-in  compatible    test      HTML, JSON
 npm, PyPI   rules     or local                SARIF
```

| Stage | Does | Release 1 |
|---|---|---|
| Acquire | Fetches a target safely into a read-only snapshot | Folder, GitHub, npm, PyPI |
| Inspect | Runs fixed checks in parallel | Engines and built-in checks |
| Investigate | AI proposes findings; evidence is verified | Any language |
| Probe | Tests something that is running | Two-user access test |
| Connect | Links findings into attack paths | Fixed path rules |
| Rate | Applies rating rules | Core only |
| Report | Writes results | Terminal, HTML, JSON, SARIF |

The stage order is fixed. Within a stage, parts run independently, and one failure does not stop the others.

## 3. Shared data

| Object | Meaning |
|---|---|
| **Target** | What the user asked to scan, such as `npm:some-tool@2.3.1` |
| **Snapshot** | The read-only files, their checksums and origin |
| **Fact** | Something observed, with no judgement: a route, login check, dependency, install script or network address |
| **Finding** | A possible problem with severity, confidence, evidence and fix |
| **Coverage** | What each part completed, skipped or failed |
| **Attack path** | Ordered links between findings and facts |
| **Scan result** | All of the above, tool versions and the rating |

**Facts make the platform language-neutral.** A Java check and a Python check both produce the same `route` and `guard` facts, so the access map, probes and path rules work with either.

```json
{
  "kind": "route",
  "method": "GET", "path": "/orders/{id}",
  "guards": ["login"], "expected": "owner",
  "location": {"file": "src/Orders.java", "line": 42},
  "producer": "ai-investigator", "confidence": "AI_SUSPECTED"
}
```

The result format carries a schema version. Within a major version, fields may be added but not removed or given a new meaning. Unknown fact kinds are kept and ignored by parts that do not understand them.

## 4. Extension points

| # | Extension | Add one to | Form | Opens to others |
|---|---|---|---|---|
| 1 | **Rule pack** | Detect a new code pattern | Data | Release 1 |
| 2 | **Path rule** | Recognise a new attack path | Data | Release 1 |
| 3 | **Framework pack** | Teach routes and login checks for Spring, Rails, etc. | Data | Release 1 |
| 4 | **AI playbook** | Guide the AI on a new type of problem | Data | Release 1 |
| 5 | **Source** | Scan a new target type | Go code | Inside the project |
| 6 | **Check** | Add an engine or analyser | Go code | Inside the project; plugins later |
| 7 | **Probe** | Test a running app in a new way | Go code | Inside the project only |
| 8 | **AI provider** | Use another AI service | Go code | Inside the project |
| 9 | **Reporter** | Add an output format | Go code | Inside the project; or read the JSON |
| 10 | **Result store** | Keep history | Go code | Release 4 |

Probes stay inside the project because they send traffic and can cause damage.

**Code interfaces (sketch)**

```go
type Source interface {
    Info() PartInfo
    Match(ref string) bool
    Acquire(ctx context.Context, ref string, g Guard) (Snapshot, error)
}

type Check interface {
    Info() PartInfo                    // name, version, needs, produces
    Applies(s Snapshot) bool
    Run(ctx context.Context, s Snapshot, out Sink) error
}

type Probe interface {
    Info() PartInfo
    Plan(facts FactReader) ([]Action, error)            // proposes only
    Judge(results []ActionResult, out Sink) error       // never sends traffic
}

type Provider interface {
    Info() PartInfo
    Complete(ctx context.Context, r Request) (Response, error)
}

type Reporter interface {
    Info() PartInfo
    Write(ctx context.Context, r ScanResult, w io.Writer) error
}
```

- **Sink** can only add facts, findings and coverage. It checks format and redacts secrets.
- **Guard** is our code's only route to the network, and enforces size, time and address limits. Code review and automated checks block direct network use elsewhere in the project. Engines are separate programs: OSV-Scanner contacts its own service directly, which setup discloses.
- **Probes propose actions; the core validates and sends them.** The same rule applies to AI-proposed tests.

**Data pack example**

```
packs/spring/
  pack.json           name, version, licence, minimum sqrt version
  rules/              code patterns
  framework.yml       how routes and login checks appear
  paths.yml           attack path rules
  playbooks/          AI guidance
  tests/              vulnerable and fixed samples
```

Every rule needs a vulnerable sample it catches and a fixed sample it ignores.

## 5. Keeping extensions safe

Scanners were used to attack their own users in 2026, so extensions are treated as a possible attack route.

- **Nothing installs or updates by itself.** Users add packs explicitly; versions and checksums are pinned in `sqrt.lock`.
- **A scanned target can never supply its own packs or plugins.**
- **Data packs cannot run programs or access the network.** Their AI playbooks can still mislead the AI, so playbooks get the same read-only tools and evidence checks.
- **The report lists every pack used.** Findings from outside packs are labelled with their origin.
- **Official packs are reviewed.** Signing is added before any public catalogue opens.

**Third-party code plugins come later, not in release 1.** The preferred route is WebAssembly, where a plugin gets only the files and abilities the core hands it. An ordinary separate program could ignore its declared permissions. We confirm this with a small trial before committing.

## 6. How later releases fit

| Addition | Uses | Core change |
|---|---|---|
| Java, Go, PHP or C# rules | Rule pack and framework pack | None |
| Docker images | New source, Trivy check | None |
| Live attack testing | New probes using Nuclei and ZAP | Yes: Guard must contain engines that send their own traffic |
| Sealed sandbox | New runner that produces network and file facts | Yes: virtual machine control in the Probe stage |
| Android and desktop apps | New sources and checks | None expected |
| Memory fuzzing | Sandbox runner, new probe, AI-drafted test programs | None beyond the sandbox |
| AI app attack tests | New probes and playbooks | None expected |
| Cloud checks | New source and checks | Yes: cloud credential handling |
| Dashboard | Runs the core and stores scan results | Result store, job queue, login |

## 7. Code layout

```
cmd/sqrt/            command line
internal/core/       stages, rating, attack paths
internal/model/      shared data and schema
internal/guard/      network, limits, consent, redaction
internal/source/     folder, github, npm, pypi
internal/manifest/   recognises dependency files
internal/engine/     pinned engines, install and run
internal/check/      engine adapters and built-in checks
internal/ai/         investigator, evidence check, providers
internal/probe/      access test
internal/report/     terminal, html, json, sarif
packs/               official data packs
testdata/            harmless vulnerable and fixed samples
```

Dependencies point inward: parts import `model` and `guard`, never each other. Go interfaces stay internal until release 1 has proved them, so they can change without breaking outside users. The JSON result and pack formats are public from release 1.

## 8. Choices and trade-offs

| Choice | Instead of | Why | Cost |
|---|---|---|---|
| One program | Separate services | Easy to install and secure | Dashboard later needs a job runner |
| Fixed stages | Custom workflows | Predictable and testable | Less flexible |
| Shared facts | Findings only | Languages and tools can combine | Formats need careful design |
| Data packs first | Code plugins first | Safer, easier to contribute | Cannot express every check |
| Engines as separate programs | Built into ours | Isolated failures, mixed languages | Larger download, output conversion |

## 9. Proof the extension points work

Before release 1 ships:
1. Add a framework pack for a language without fixed rules, **without changing Go code**, and show the access map improves.
2. Add a new check by creating one package and registering it in one place.
3. Load a faulty pack and show the scan reports it and continues.
4. Show that a pack cannot remove a finding, lower a rating or reach the network.
