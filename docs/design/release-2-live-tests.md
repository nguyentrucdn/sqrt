# Release 2, part 1: attack tests on a running app

Date: 2027-01-02. Status: **approved 2027-01-02, and built in part.** Sections 1 to 11 are the approved design, corrected where the program works differently. Section 13 lists what is **not built**.

Release 2 has three parts, each with its own design: **(1) attack tests on a running app**, (2) Docker images, (3) a sealed sandbox for unknown apps. This covers part 1 only.

## 1. Why

Reading code can only suggest that a flaw exists. Sending a harmless attack to the running app can prove it. Release 1 does this for one question: can one user see another's data? Part 1 adds injection, login, sessions, settings and exposed files.

It is for people testing **their own** app, on their computer or on a test server they control.

## 2. Decided and proposed

**Decided by the user**
- Tests may reach this computer **and** the user's own test servers.
- Approach C: our own tests for attacks, plus selected Nuclei checks sent through a filter we control.

**Shown to the user, no objection raised**
- Proof of control by a file on the server, checked before every run and during it, for that exact address only.
- No following links or redirects to other sites. Slow, read-only and capped by default. Changes need an extra option and a yes.
- Never denial of service, deleting data, or password guessing beyond a few tries on the user's own test accounts.
- Attacks that need the app to call back are NOT TESTED on remote servers.

Everything else is a design choice open to correction.

## 3. Approaches considered

| Approach | Trade-off | Outcome |
|---|---|---|
| A. Our own tests only | Every request obeys our rules, but fewer kinds of check | Not chosen |
| B. Run ZAP and Nuclei | Wide coverage quickly, but they send their own traffic, ZAP needs Java, and there is more noise | Not chosen |
| **C. Our own tests plus filtered Nuclei** | Best coverage, most work, and the filter must be airtight | **Chosen** |

## 4. Goals, non-goals and anti-goals

**Goals**
- Prove the flaws in section 7 on a running app, with evidence the user can repeat.
- Make it very hard to aim sqrt at a server the user does not control.
- Say plainly what was not tested.

**Not in part 1**
- Docker images and the sandbox (parts 2 and 3). Apps that need a browser to log in, such as single sign-on. Two-step login. WebSocket, gRPC and GraphQL beyond plain requests. Windows.
- ZAP. Downloading or updating Nuclei checks outside a sqrt release. User-supplied Nuclei checks.
- AI choosing or writing attacks.

**Anti-goals: it fails if it**
- sends one test to another computer that was not proved;
- damages or overloads the app under test;
- reports a flaw that is not there and calls it CONFIRMED;
- treats "no attack worked" as "safe".

## 5. What the user sees

```
$ sqrt test --url https://staging.myapp.com --app ./my-app
Not tested yet. To prove you control this server, put a file on it:
  address:  https://staging.myapp.com/.well-known/sqrt-7f3a9c.txt
  content:  sqrt-proof 5d21…
Then run the same command again.

$ sqrt test --url https://staging.myapp.com --app ./my-app
Proof found. This will send up to 5,000 requests, at most 5 a second.
It only reads, but an app can change data when a page is opened.
Is staging.myapp.com a TEST server, with no real customers? Type its name to continue:
> staging.myapp.com

RISK: HIGH   1 reason

✗ Search runs database commands typed by a visitor      CONFIRMED
  GET /search?q=
  Found: an always-true condition returned the normal answer, while an always-false one returned a different one
  Repeat: sqrt test ... --only "GET /search"
? NOT TESTED: server-side requests (the server cannot call back to this computer)
```

| Option | Meaning |
|---|---|
| `--app FOLDER` | The app's code. Gives the routes, inputs and `sqrt-access.json` |
| `--allow-changes` | Also send requests that can change data (section 7). Asks again |
| `--only "METHOD /path"` | Test one route |
| `--max-requests N` | Lower the limit. It cannot be raised above the built-in one. **Not built** |
| `--confirm-test-server HOST` | For scripts, replaces the question, for both kinds of address |

- `sqrt access` keeps working. It uses the same sender, so it can also reach a proved test server.
- **Not built:** without `--app`, sqrt reads links and forms from the app's own pages, starting at `/`, up to 200 pages on the same address. The report says that routes may be missing. Today `--app` is required.
- Accounts A, B and admin come from the same environment variables as today. Without them, only tests that need no login run, and the rest are NOT TESTED.

## 6. Who may be tested

Two kinds of address exist. Everything else is refused.

| | This computer | Test server |
|---|---|---|
| Proof | Not needed | File on the server |
| Question | First time for each address: does this app use only test data? | Every run: type the server's name |
| Connection | http or https | https with a valid certificate. http only for private network addresses, with a warning |
| Speed | 20 a second, 4 at once | 5 a second, 2 at once |
| Limit for one run | 20,000 requests, 30 minutes | 5,000 requests, 30 minutes |
| Callback tests | Yes | No |

**Proof**
1. sqrt makes two random values for each address (scheme, host and port) and keeps them in the user's settings folder. One goes in the file name and the other in its content, so a server that repeats the address in its answer does not pass.
2. Before each run it fetches the file, and also a made-up neighbour name, which must **not** return the same content. No redirects are followed.
3. The name is looked up once. Every later connection goes only to the addresses found then. Link-local (including cloud metadata), multicast and unspecified addresses are always refused.
4. The proof is checked again every 5 minutes during a run. If it is gone, the run stops and reports what it has.

**What proof does not show.** It shows control, not permission from a hosting company, and not that the server is a test server. That is why the user types its name. The README tells people to check their host's rules.

**This computer is not always safe.** A local address can be a tunnel to another server, and a local app can use a live database. sqrt cannot see this, so it asks, and the question says so.

**Health.** The sender measures normal response time first. It halves its speed when the app slows to three times normal, and stops after 10 failed connections in a row, or when more than 15 of the last 50 answers are new trouble. New trouble is a failed connection, or a server error (5xx) for an address that worked before or was not asked before.

**Guessed addresses.** Some apps answer 500 for every address they do not have, and the tests for exposed files ask for many of those. A server error for such a guess is not new trouble if two things hold: a made-up address also gets a server error, and the first page that worked in this run, asked again right after the error, still works. So an app that worked and starts to fail still stops the run. Guesses that got an error are NOT TESTED, never clean.

After a stop or an interruption, the report names every route, input and group of tests that was not finished, with the reason.

## 7. What is tested

"Changes" means it runs only with `--allow-changes`.

**What a default run sends**
- Only GET and HEAD, with two exceptions: logging in, and logging out of a session that sqrt itself started.
- So injection through forms and JSON bodies is **not tested**, and the report names each such input. Only `"reads_only": true` on a route in the map allows it, for example for a search that uses POST. Testing it on routes that write, with `--allow-changes`, is **not built**.
- When that is built: on a route that may write, sqrt never sends a condition that is always true, because that could change every row. It uses conditions that match nothing, errors, sums and delays.

| Class | Test | CONFIRMED when | Changes |
|---|---|---|---|
| B1 SQL injection (NoSQL: not built) | True and false conditions; database errors | A true condition gives the normal answer and a false one does not, twice. An error alone is LIKELY, and only after the conditions were tried | |
| B2 Command injection | Ask the shell to do a sum; short delay | The sum's answer appears twice, or a 3-second delay follows the input twice | |
| B3 Template and code injection | Ask the template to do a sum | The answer appears twice and the typed text does not | |
| B4 Cross-site scripting | Harmless marker with special characters | Never: no browser is used. An unescaped marker where a browser would run it is LIKELY | |
| B6 Path traversal | Read a standard, harmless system file | Its known first line appears. Only that line is kept | |
| B7 Server-side requests | Give a one-time address on this computer | The app calls it | |
| B8 File upload, **not built** | Upload a harmless text file with a risky name | It can be opened again as a runnable type | Yes |
| B9 XML external entities, **not built** | One-time address on this computer | The app calls it | Yes |
| B10 Header injection, **not built** | Line break with a marker header | The marker comes back as a header | |
| B12 Open redirect | Outside address in redirect inputs | The answer sends the visitor there | |
| A4 Login bypass | Other spellings and headers for GET routes that need login | Content private to A is returned without login | |
| A5 Hidden fields | Look for password or token fields in answers. With changes: send extra fields such as a role | A value shaped like a password hash or key appears outside a login answer, or the extra value was kept. A field name alone is LIKELY | Partly |
| A6 No attempt limit | 6 wrong passwords on account B, last in the run | Never: LIKELY if all 6 are answered alike | Yes |
| A7 Sessions and tokens | Token with no signature or a changed one, only if the login is a JWT bearer token; cookie settings, which are LIKELY. **Not built:** an expired token, and an old session after logout | The bad token still returns private content | |
| A8 Cross-site request forgery, **not built** | A change the user wrote in the map, sent as if from another site, but only in a form that a real browser would send | The change happened | Yes |
| A10 Skipped step | The final action of a flow written in the map, without the earlier steps | The app accepted it, and the `result` page shows the expected value or text | Yes |
| C1, C3 Debug pages and exposed files | Nuclei checks, plus our own for `.git`, `.env`, `.DS_Store` and two debug pages. **Not built:** source maps | Our own check sees the file's known structure. Nuclei alone is LIKELY | |
| C2 Browser protections | Headers of one HTML page (nosniff, frame protection, and HSTS on https), and a foreign origin | The header is missing twice: one LOW finding for the app. Or a private answer is shared twice with a foreign origin, for only the cookies that a browser would send (see below) | |
| C5 Forgotten APIs, **not built** | Documented or older routes that the code does not list | Never: LIKELY if it gives an answer different from a made-up address | |
| C6 Leaks in errors | Errors caused by the injection tests, and the normal answer of a route with a login | Never: a stack trace or internal path is LIKELY, once for each route | |
| H1 Race condition, **not built** | One change from the map, 5 at once. This computer only | The `result` page shows that it took effect more often than `allowed` | Yes |
| H3 Forged webhook | A webhook from the map without a valid signature | The app accepted it, and the `result` page shows the expected value or text | Yes |

**Left out of part 1, although the roadmap lists them for release 2**

| Class | Why | Until then |
|---|---|---|
| B5 deserialization | A safe, general proof does not exist | Code rules |
| B11 prototype pollution | A successful test can break the app until it restarts | Code rules |
| C4 request smuggling | Can affect other people who share the same front server | NOT TESTED |
| A9 database row rules | Supabase usually runs at a separate address, which needs its own proof and design | Policy files, release 1 |
| C8 failing open, D3, D4, I7 | Need network interception or service-specific tests | Code rules and AI |

Every run names the classes that are not built. The [roadmap](../roadmap.md) shows the corrected numbers.

**Inputs.** `sqrt-access.json` gains these optional fields: `inputs` for each route (name; place: path, query, header, cookie, form or JSON; and a normal example value), `reads_only` and `webhook` on a route, and `flows` (ordered steps, for A10). sqrt fills `inputs` from framework packs, OpenAPI files, and the query in an example. **Not built:** a `logout` path, and inputs from forms and links. The user can correct them. Maps from release 1 still work.

**Proving a change.** An answer of "200 OK" does not prove that something happened. Each change test in the map therefore has a `result`: a page to read before and after, the field or text to look for, and how often it is `allowed` to change. For a field, `becomes` names the value expected after the change. Without a `result`, the test is NOT TESTED. Without `becomes`, A10 and H3 are at most LIKELY when a field changed. An accepted request without a visible change is NOT TESTED, because an earlier run may have left the change there.

**Open sharing with other websites (C2).** A website can read private data only with a login that the browser sends by itself. So the proof is a request with only the cookies that a browser sends from another site: `SameSite=None` and `Secure`, and not `Partitioned`, as the app's own `Set-Cookie` says.
- It is CONFIRMED and HIGH if that request gets user A's private answer and permission to share it, twice.
- If the cookie's settings were not seen, or `SameSite` is missing, it is LIKELY and MEDIUM, because browsers differ.
- If the login is a token, or the browser would hold the cookie back, it is LIKELY and LOW. The app still trusts every website, and only the login protects it: for example, other addresses under the same main domain count as the same site.

**Forged requests (A8), not built,** follow browser rules. The test runs only if login uses a cookie that a browser would attach from another site, and the request needs no permission check first. Otherwise the report says the browser protects it. If the cookie came from an environment variable, its settings are unknown, so the result is at most LIKELY.

**Logout (A7), not built,** uses a separate session that sqrt opens with the account's password, at the end of the run. It never ends a session the user supplied.

**Order.** Injection, login tests, browser headers, our own list of exposed files, then the change tests. Nuclei comes last, because it asks for many addresses that most apps do not have. `sqrt test` does not run the code rules or AI, and does not read earlier reports. A test that finds nothing never lowers or removes a finding.

**Not built:** running the code rules first, testing the inputs that they suspect first, and joining a proved suspicion with the finding in the code.

**Attack inputs** are harmless by design: sums, markers, short delays, conditions. None writes, deletes, installs or opens a shell. Each one is listed in a single file so that it can be reviewed.

Routes whose names suggest an action, such as `/logout`, are skipped as today, unless the user wrote them in the map for a change test. DELETE is never sent.

## 8. The one sender

```
 our tests ──► planned requests ──┐
                                  ▼
                        ┌──────────────────┐      proved address
 Nuclei ──► filter ───► │  sender (guard)  │ ───► only
 (sealed: can reach     │ proof, speed,    │
  only the filter)      │ limits, log      │
                        └──────────────────┘
```

- **All traffic leaves through the sender** in `internal/guard`, which enforces section 6. Tests plan requests and judge answers; they never open a connection.
- It identifies itself as `sqrt-scanner`. The command prints a log of method, path and status. The log holds no passwords, tokens or answers.
- Answers over 5 MB are not used. The tests for exposed files then say NOT TESTED. The injection tests do not say so yet.

**Nuclei**
- Pinned to an exact version and checksum like the other engines: 3.11.1, or newer once public for two weeks. Never below 3.10.0, which fixed five published flaws. About 55 MB more at setup. It is optional: without it, those checks are NOT TESTED.
- **The filter** is a small server on this computer. Nuclei is told that the filter *is* the target, so the filter sees every request in full, even for https sites. It passes only GET and HEAD without a body, drops `Host`, login and forwarding headers, and hands the rest to the sender.
- **Nuclei is sealed by the operating system**, so that it can reach only the filter even if it misbehaves. On macOS this uses `sandbox-exec`; a trial confirmed that it allows one local port and blocks others and the internet. On Linux it uses a separate network space. **If sealing is unavailable or its self-test fails, Nuclei does not run**, and the report says why.
- It gets an empty home folder and no environment variables, so it never sees the user's keys or test accounts. Update checks, callback servers and cloud uploads are switched off.
- **Checks are chosen, not downloaded.** A set from the MIT-licensed `nuclei-templates` project is copied into `packs/exposed`, with its licence and source version. Only plain GET or HEAD requests to the target are allowed: no scripts, browsers, files, callbacks, word lists or other addresses. A test rejects any check that breaks this. A count of two folders found 466 of 1,759 that fit; we pick from those, favouring exposed secrets and debug pages.
- A match is dropped if a made-up address on the same site matches too, since some sites answer every address.

## 9. Results

Live findings use the existing result format, ratings and reports.

- **CONFIRMED** needs the proof in section 7, seen again in a second, separate attempt. Tests that change data run once, because some actions cannot be repeated; the before and after readings are their proof. **LIKELY** means strong signs without proof.
- Each finding gives the route, input, a short piece of evidence and the command to repeat it, with `--only` if it belongs to one route. Tokens, private data and query values are left out.
- Every route and class that could not be tested is listed with the reason. The text report joins equal reasons and never cuts a line about a whole class or step. If it shortens a list of routes, it says by how many and how to see all. A run that stopped early, or that tested no route, is **INCOMPLETE**.
- Exit codes do not change.
- Nothing from the running app is sent to an AI.

## 10. Testing and success

These are the goals. What was really measured is in [accuracy.md](../accuracy.md).

- The sample shops in Go, JavaScript, Python, Java and Ruby gain a vulnerable and a fixed version of each class that fits them. **Every planted flaw in the "CONFIRMED when" column is found, and no fixed version is flagged.**
- Each class in section 7 has at least one vulnerable and one fixed sample before it is called supported. Others are marked EXPERIMENTAL.
- Attempts to escape are tested: redirects, a name that changes address, metadata addresses, a missing or copied proof, a proof removed mid-run, and a server that repeats the request.
- A test runs a deliberately hostile program in Nuclei's place, and shows that it reaches nothing except the filter, on macOS and Linux.
- A test app counts requests and shows that the speed and total limits hold.
- Default runs leave the sample shops' data unchanged. With changes allowed, an injection test never alters more than the test's own record.
- Safe apps that only look unsafe are not called CONFIRMED: cookies a browser would withhold, login answers that hold tokens, and sites that answer every address.
- We also run it on two well-known practice apps with published flaws, and publish what it finds, misses and gets wrong in `docs/accuracy.md`.

## 11. Build order

| # | Milestone | The user can then |
|---|---|---|
| 1 | Sender, proof of control, `sqrt access` on test servers | Run the two-user test on a test server |
| 2 | Inputs and injection tests | Prove injection flaws |
| 3 | Login, session and token tests | Prove login flaws |
| 4 | Settings and exposed files, with sealed Nuclei | Find leaked files and debug pages |
| 5 | Tests that change data | Prove skipped steps, extra fields and forged webhooks. Forged requests and races were planned here, but are not built |
| 6 | Accuracy and release | Trust published figures, in version 0.2.0 |

Milestone 4 begins by proving the seal on both systems. If Linux cannot be sealed on common versions, we ship Nuclei checks for macOS only and say so, rather than weaken the rule.

## 12. Left to the builder

Package layout, exact attack inputs, which Nuclei checks to include, report wording, and how Linux sealing is done, within the limits above.

## 13. Not built

Every run names these classes, except the delay for B1.

**Classes**
- A8 forged requests, B8 file upload, B9 XML, H1 races, C5 forgotten APIs
- A7: expired tokens, and old sessions after logout
- B1: NoSQL, and a delay as proof
- B10 header injection: the standard HTTP client does not send the line break that it needs. The report says so once
- C3: source maps

**Injection into routes that write.** `--allow-changes` does not test inputs in forms and JSON bodies. The report names each one as not tested.

**Around the tests**
- Code rules first, suspected inputs first, and one finding for a suspicion and its proof
- Finding routes by following links when there is no `--app`, and inputs from forms
- `--max-requests`
- Sealing Nuclei on Linux
