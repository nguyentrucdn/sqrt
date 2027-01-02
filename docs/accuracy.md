# What sqrt finds, misses and gets wrong

Measured on 1 January 2027 with the program as built for release 1, on one busy laptop. These are small tests. They show how the checks behave, not how often they will be right on your app.

**In short**

- All 17 core classes tested with fixed rules found the vulnerable sample and stayed quiet on the fixed one. We wrote both samples, so this is the easiest possible test.
- Of 206 popular packages, 6 are rated HIGH and none CRITICAL. 5 of the 6 have published flaws in dependencies. The sixth runs code on request on purpose.
- AI review was measured only with a small model on a laptop. **No hosted model, such as Claude, has been measured.**
- We have not measured how many unknown flaws sqrt misses in real apps. Assume that it misses many.

## Core classes

Each class has one vulnerable and one fixed sample. Run `go test -tags live ./test -run CoreClasses` to repeat this.

| Classes | Tested with | Found | False alarms |
|---|---|---|---|
| A9, B1, B2, B3, B5, B6, B7, D1, E1, E2, E5, F1, F2, F3, I4, L1, L2 | The real program on 17 pairs | 17 of 17 | 0 |
| A1, A2, A3 | A vulnerable and a fixed shop in Go, JavaScript, Python, Java and Ruby, while running | 15 of 15 | 0 |
| E3 | Imitations of packages that differ from their source | Unit tests only | — |
| A10 | AI review only | See below | See below |

Writing these pairs found one real gap: full write access (`permissions: write-all`) in a workflow with a single job was not reported. It is now.

The A1 to A3 test was given the right access map. Finding the routes in your code is a separate step that can miss some, and the map needs your check.

## Popular packages

We scanned 103 npm and 103 PyPI packages that many projects use, in their newest version, without AI. Popular packages are rarely harmful, so a high rating here is a warning about sqrt itself. We read the reason for every HIGH.

| Rating | npm | PyPI |
|---|---|---|
| CRITICAL | 0 | 0 |
| HIGH | 4 | 2 |
| MEDIUM | 16 | 19 |
| LOW | 83 | 82 |

| HIGH | Reason | Right? |
|---|---|---|
| cheerio, request, sequelize, socket.io, awscli | Published flaws in the package or its dependencies | Yes. Whether your app can reach the flaw is not checked |
| scrapy | A remote control feature runs code it is sent | True, but intended, and it asks for a login |

**The first run was worse.** It rated `requests` CRITICAL, and `mypy`, `pillow`, `numpy`, `tox` and `node-fetch` HIGH, all wrongly. We fixed the causes and scanned all 206 again. The last run then showed one more false HIGH, `scikit-learn`, because of a link in a comment. We fixed that and scanned only that package again; the table includes it. We corrected the rules using these same packages, so expect more false alarms on packages we have not tried.

**MEDIUM means "worth a look", and much of it is noise.** The most common reasons were code that differs from the public source (13 packages, often because a build step changes it), published flaws (9), and files that look like private keys but are usually test data or code that handles keys (7).

**34 scans ended INCOMPLETE.** For 28 PyPI packages, deps.dev had no list of dependencies for the newest release yet. For 6 npm packages, some files took too long or could not be read: webpack, next, sass, immer, vite and xml2js.

Half of the scans took 7 seconds or less, 9 in 10 took at most 68 seconds, and the slowest took almost 11 minutes, with three running at once.

## Harmful packages

We do not keep real malware. The tests use harmless imitations of a worm that steals keys at install, planted files for AI tools and editors, a Python start-up file, and code that reads a build's memory. All are found, and the key thief is rated CRITICAL. An independent reviewer also hid a thief among 200 harmless files, which at first lowered the rating from CRITICAL to HIGH. That is fixed.

We have not measured detection on a collection of real malware.

## AI review

We have 8 pairs of small samples. Only 5 were measured with the final version, once each, using `qwen3.5:9b` on a laptop. We stopped there because the computer ran short of memory.

| Sample | Vulnerable: found | Fixed: quiet |
|---|---|---|
| Ruby, command injection | Yes | Yes |
| PHP, payment step that can be skipped | Yes | Yes |
| Go, hidden sending of keys | Yes | No, one report of a different kind |
| Java, another user's invoice | Yes | Yes |
| C, memory overflow | Yes | Yes |
| C#, transfer without approval | Not measured | Not measured |
| Supabase, open table | Not measured | Not measured |
| Python, AI feature | Not measured | Not measured |

**Do not read this as 5 out of 5.** A model answers differently each time. In earlier runs, with earlier versions of the second look:

- without a second look, it reported problems in 4 of 5 fixed samples, and missed the C# sample
- with the first version of the second look, it missed the Ruby and Go samples, and still reported the fixed Ruby sample

Each review took between 2 and 18 minutes. This is why AI findings are marked **AI SUSPECTED** and never rate above MEDIUM. To measure the model you use, see "Develop" in the [README](../README.md#develop).

## Live injection tests (release 2)

`sqrt test` sends harmless attacks to a running app. We wrote a small shop in five languages, each with a vulnerable and a fixed version, and ran the real program on all ten. Run `go test -tags apps ./test -run LiveOnRealApps` to repeat this.

- **Found** and **missed** are about the vulnerable version. **Found (L)** means LIKELY. Otherwise it is CONFIRMED.
- **No fixed version was flagged for any injection or access class.** Every app, the fixed ones too, gets one LOW finding for missing browser-protection headers (C2, note 5), because the shops do not set those headers. That is a true observation, not a false alarm.
- **n/a**: the standard library has nothing that fits, or sqrt has no check for that language.
- A run without `--allow-changes` left the memory and files of every shop unchanged.

| Class | Go | JavaScript | Python | Java | Ruby |
|---|---|---|---|---|---|
| B1 SQL injection | Found ¹ | Found | Found | Found ¹ | Found ¹ |
| B2 command injection | Found | Found | Found | Found | Found, by delay |
| B3 template or code injection | **Missed** ² | Found | Found | n/a | Found |
| B4 reflected XSS | Found (L) | Found (L) | Found (L) | Found (L) | Found (L) |
| B6 path traversal | Found | Found | Found | Found | Found |
| B7 server-side request | Found | Found | Found | Found | Found |
| B12 open redirect | Found | Found | Found | Found | Found |
| A4 login bypass | Found | Found | Found | Found | Found |
| A5 password hash in an answer | **Missed** ³ | Found (L) | Found (L) | Found (L) | **Missed** ³ |
| A5 extra field in a write (`--allow-changes`) | Found | Found | Found | Found | Found |
| A6 no attempt limit (`--allow-changes`) | Found (L) | Found (L) | Found (L) | Found (L) | Found (L) |
| A7 unsigned or changed token | Found | Found | Found | Found | Found |
| A7 cookie without protection | Found (L) | Found (L) | Found (L) | Found (L) | Found (L) |
| A10 skipped step (`--allow-changes`) | Found | Found | Found | Found | Found |
| C1 debug page | Found | n/a | n/a | Found ¹ | n/a |
| C2 open CORS, cookie login | Found | Found | Found | Found | Found |
| C2 missing security headers ⁵ | Found | Found | Found | Found | Found |
| C3 public `.git` and `.env` | Found | Found | Found | Found | Found |
| C6 stack trace in an error | Found (L) | Found (L) | Found (L) | Found (L) | **Missed** ⁴ |
| H3 forged webhook (`--allow-changes`) | Found | Found | Found | Found | Found |

1. **A stand-in, not the real thing.** Go, Java and Ruby have no database in their standard library, so a small program reads the condition of the query. JavaScript and Python use real SQLite. The Java debug page imitates Spring Actuator.
2. Go templates cannot multiply, and sqrt asks for a multiplication.
3. The field is called `passwordHash` or `password_digest`. sqrt knows only names such as `password`.
4. In Ruby, sqrt does not recognise the usual form of this stack trace. It now reads the JavaScript one.
5. Missing `X-Content-Type-Options`, frame protection, and on https `Strict-Transport-Security`. One LOW finding for each app, seen twice, on an HTML page. It is reported whether the app is otherwise vulnerable or not.

**Other limits these shops showed**

- **An app that answers strange input with error 500 stops the run early.** sqrt protects the app by stopping after too many failures, so the report is INCOMPLETE. The C6 page therefore has a run of its own.
- On a route with several inputs, only the input under test gets its example value. An app that needs the others may answer with an error, and a flaw can be missed.
- Not built yet: the delay test for B1, and using an old session after logout (A7).
- C1 and C3 with Nuclei (3 of 30 checks, macOS only) were tried on the Go shop only. They were found (LIKELY), and the fixed version was quiet.

**Writing the shops found eight mistakes in sqrt, now fixed.** It missed SQL injection when the route's example was not part of its path, inside `LIKE '%...%'`, and when answers were short. It called a flaw LIKELY if a database error appeared, without trying the proof. It missed files when the app was more than 6 folders deep, and stack traces caused by its own tests. It also gave two false alarms: text that is not HTML (B4), and a redirect to the app's own "you are leaving" page (B12).

**About the change tests (A5, A6, A10, H3).** A6 is at most LIKELY: six refusals that look alike are a sign, not proof, because a limit may start later. A10 depends on a flow that you write in the map and that starts from a clean state. **A second run without resetting the test data cannot judge A5, A10 and H3.** The result page may already show the change, so they are NOT TESTED unless the app clearly refuses.

- A10 and H3 are CONFIRMED only if the app accepted the request and the result shows the value in `becomes`, or the text. Any other change of a field is at most LIKELY, because it may mean "rejected". A page that changes by itself once a minute or less often could be taken for such a change.
- After an accepted request, sqrt waits about 4 seconds for the result. Slower background work is NOT TESTED in A10 and H3, but in A5 it is missed.
- A5 sends the write twice, first without the extra field. It tries the field in the body, or inside the one object that the body wraps (then not beside that object), and says so when other objects were not tried.
- "Already done" is recognised in English only. Without `becomes`, an app that answers a repeated payment with 409 and other words can look like one that refuses a skipped step. Login steps are recognised by common English paths.

Header injection (B10) is reported as NOT TESTED: the standard HTTP client will not send the line break it needs. These figures come from samples we wrote, so they show the probes work, not how often they are right on real apps.


## Two practice apps with published flaws

The samples above are ours, so they show the probes work, not how often they are right on real code. To check against software we did not write, we ran sqrt on two well-known deliberately-vulnerable apps, each sealed on this computer so it could reach nothing but the test, with no access to our files and no internet. sqrt built its own map and inputs; we gave it a login token from a normal account. These are vulnerable-on-purpose apps, so "found" is the point; the value is that it found real flaws without hand-written inputs, and that the fixed build stayed quiet.

**OWASP Juice Shop 20.5.0** (MIT), a large Node/Express shop. One run as a logged-in user, 446 requests:

- **CONFIRMED:** SQL injection in the product search (B1), and an unsigned or changed token accepted on five routes (A7).
- **LIKELY:** a secret-shaped field in an answer (A5), over-shared CORS on five routes (C2), and a stack trace in an error (C6).
- CORS is LIKELY, not CONFIRMED, because this app logs in with a bearer token, which a browser would not send from another site. On an app that logs in with a cookie, the same flaw is CONFIRMED. This is the rule working on real code.
- Juice Shop rebuilds its database when it starts, and it carries deliberately-vulnerable example code that sqrt reads as routes, so a run also lists many routes as not tested.

**VAmPI** (erev0s, MIT), a small Flask API with a switch for a vulnerable or a fixed build:

- **Vulnerable build:** SQL injection CONFIRMED in the user lookup (B1). 122 requests.
- **Fixed build:** nothing reported. 124 requests. This is the pair that matters for false alarms: the same test, the same inputs, no finding on the fixed build.

We did not measure how many of each app's known flaws sqrt misses; that needs a labelled list of every flaw, which we have not built. So read this as evidence that the tests fire on real code and that the fixed build is quiet, not as a hit rate.

## Known gaps

- An input that passes through another file is missed by the code rules.
- Code that setuptools may load to read a version number is not treated as code that runs at install.
- A careful attacker can write code that none of our signs recognise.
- The tests above use the sizes, languages and styles we thought of. Yours may differ.

Found a miss or a false alarm? Please open an issue with the smallest example that shows it.
