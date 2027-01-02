# sqrt

An open-source security scanner. Use it to check **your own app**, or to check **an app before you use it**.

> **Early development.** Today it finds dependencies with known security flaws, packages listed as malicious, leaked secrets, unsafe GitHub Actions, common code flaws in JavaScript, TypeScript and Python, harmful install scripts, planted AI tool files, code that steals keys, packages that differ from their public source, and open database rules (Supabase and Firebase). With an AI service, it also reviews code in any language for missing access checks and other logic mistakes. It can also test your running app: whether one user can open another user's data, and, with harmless attacks, some injection, login and configuration flaws. A clean result does not prove an app is harmless. See the [roadmap](docs/roadmap.md).

## Try it

sqrt runs on macOS and Linux. To build it, you need Go 1.27 or later:

```
go build -o bin/sqrt ./cmd/sqrt
./bin/sqrt setup
./bin/sqrt scan npm:express@4.17.1
```

Or download a built copy from the [releases page](https://github.com/nguyentrucdn/sqrt/releases). Choose `darwin_arm64` for a Mac with Apple silicon, `darwin_amd64` for an Intel Mac, or the matching `linux` file. Before you unpack it, check that GitHub built it from this repository:

```
gh attestation verify sqrt_0.1.0_darwin_arm64.tar.gz --repo nguyentrucdn/sqrt
```

Then run `./sqrt` from the unpacked folder wherever this page says `./bin/sqrt`.

You can scan:

```
./bin/sqrt scan ./my-app
./bin/sqrt scan github.com/owner/repo
./bin/sqrt scan npm:name@version
./bin/sqrt scan pypi:name@version
```

Other ways to read the result:

```
./bin/sqrt scan ./my-app --format html --output report.html     # open it in a browser
./bin/sqrt scan ./my-app --format sarif --output sqrt.sarif     # for GitHub code scanning
./bin/sqrt scan ./my-app --format json                          # for other programs
```

Where findings can join into one attack, the report shows the steps, for example: installing a package runs a file, which reads your keys, and sends them out.

| Rating | Meaning |
|---|---|
| CRITICAL | A known malicious package, or code that runs at install, reads your keys and can send them out |
| HIGH | A serious finding, or a flaw already used in real attacks |
| MEDIUM | Worth a look. AI alone never rates higher than this |
| LOW | Only minor findings, or none |

**EXPERIMENTAL** marks a kind of problem outside the 22 core classes. Those checks have had less testing. How well the checks work, including what they miss, is in [docs/accuracy.md](docs/accuracy.md).

Run `./bin/sqrt help` for options. Exit codes: `0` below the chosen risk level, `1` at or above it, `2` failed or incomplete.

## Scan without internet

```
./bin/sqrt setup --offline            # downloads lists of known flaws, about 320 MB; repeat every week
./bin/sqrt scan ./my-app --offline
```

With `--offline`, sqrt contacts no other computer. An AI is used only if it runs on your own. The report shows the age of the lists. If they are more than 30 days old, the scan counts as **INCOMPLETE**. Only folders can be scanned this way.

## AI review (optional)

Fixed rules cannot understand what an app is for. An AI can, but it makes mistakes, so its findings are marked **AI SUSPECTED** and never raise the risk above MEDIUM.

```
./bin/sqrt setup --ai anthropic                                          # Claude; reads ANTHROPIC_API_KEY
./bin/sqrt setup --ai http://localhost:11434/v1 --model qwen3.5:9b       # a model on your own computer
./bin/sqrt setup --ai https://ai.example.com/v1 --model NAME --key-env MY_KEY
```

- You agree once at setup, and once more for each of your own projects. In scripts, add `--ai on`.
- The AI can only list, read and search files. Every finding must quote code that is really there, or it is dropped.
- It stops at a token limit (`--ai-tokens`, default 300,000), and the report says what it did not get to.
- Each suspicion gets a second look, in which the AI tries to prove it wrong. To withdraw one, it must quote real code that proves it wrong, and every report names what was withdrawn.
- "The AI found nothing" is never a pass. Code under review can contain text that misleads it.
- A local model is private and free, but slower and weaker. Give it a context of 32,000 tokens or more.

## Can one user see another user's data?

This is one of the most common serious mistakes in web apps, and only a running app can prove it. Start your app on your own computer, or use a test server that you control, with two ordinary test users, each with some data of their own. Then:

```
export SQRT_A_TOKEN=...  SQRT_B_TOKEN=...      # or SQRT_A_COOKIE, or SQRT_A_USER and SQRT_A_PASSWORD
./bin/sqrt access ./my-app --url http://localhost:3000
```

The first run writes `sqrt-access.json`: the routes it found and a guess of who may use each one. Correct it, set `confirmed` to `true`, and run again. It then opens user A's items as user B and as a stranger, and compares what comes back.

- It sends requests only to the address you give, and follows no redirects. It stops if the app starts to fail, and then reports **INCOMPLETE**.
- For an app on this computer, it asks once whether the app uses only test data. It sends at most 20 requests a second.
- **For a test server**, such as `--url https://staging.example.com`, the first run sends nothing. It tells you which small file to put on the server, to prove that you control it. After that you type the server's name for each run. It sends at most 5 requests a second and 5,000 in total, and checks the proof again every 5 minutes. A server on the internet needs https with a valid certificate.
- The proof shows that you control the server, not that your hosting company allows testing, or that the server holds no real customers. Check both.
- In scripts, add `--confirm-test-server NAME`, with the name from the address, such as `localhost`. Version 0.1.0 did not need this.
- It only opens pages, and skips addresses that name an action, such as `/logout` or `/deleteAccount`. An app can still change data when a page is opened, so **use a test database**. With `--allow-writes` it also tries changes that you wrote in the map. It never sends a delete request.
- A refusal counts only if it can show that the user is really logged in. Otherwise the route is listed as not tested.
- Routes are found for Express, NestJS, Next.js (API routes, not pages), Flask, FastAPI, Django, Spring, Rails, Laravel, ASP.NET and Go, and from OpenAPI files. This reads the code as text, so unusual styles are missed. It names the places it noticed but could not follow. **Check the list against your own app.** For anything else, set up AI review or add routes by hand.
- `checks_found` in the map is a hint, not proof that a check works.
- Every route in the map that could not be tested is listed with the reason. That does not mean it is fine.

## Send harmless attacks to your own app

`sqrt test` sends harmless attacks to a running app you control, and reports what it can prove: database, command and template injection, path traversal and server-side requests; login checks that can be skipped, tokens whose signature is not checked (only JWT), session cookies and pages missing protections, data shared with other websites, errors that show internal details, and sensitive files left public such as `.git` and `.env`.

**Not built yet**, and every run says so: forged requests from other sites, file upload, XML, races, forgotten APIs, source maps, expired tokens, old sessions after logout, and NoSQL.

```
export SQRT_A_TOKEN=...                       # optional, for routes behind a login
./bin/sqrt test --app ./my-app --url http://localhost:3000
```

The first run writes `sqrt-access.json` with the routes and the inputs it found. Inputs come from the code (query, path, body, header and cookie, for the frameworks above) and from OpenAPI or Swagger files, with their example values where given. Check it, add any inputs that are missing, then run again.

- It proves a server you control the same way as the access test: on this computer it asks once; on a test server you place a proof file. It keeps the same speed and request limits.
- By default it sends only page reads (GET and HEAD). Injection into a request that can change data, such as a POST, is tested only if you mark the route `"reads_only": true`. Otherwise each of its inputs is listed as not tested, also with `--allow-changes`.
- **`--allow-changes`** also sends requests that change data, and asks a second time before it starts. It tests four things: a write that accepts extra fields such as a role, a required step that can be skipped, a webhook without a valid signature, and no limit on wrong passwords. The first three need a `result` page in the map, which sqrt reads before and after. Add `becomes`, the value expected after the change: without it, a skipped step or a forged webhook is at most LIKELY when `result` names a field. The `help` lines in `sqrt-access.json` show how to write it.
- **Requests are really sent.** The last step of each flow is carried out, also if it is a payment. A write is sent twice: first as it is, then with one extra field.
- **Changes stay.** sqrt does not undo anything: user A may have gained extra rights, forged webhooks may have been processed, and user B may be locked out after up to 6 wrong passwords. Use a test database, and reset it before each run. **A second run without a reset cannot judge the first three tests**, because the page may already show the change, so they are listed as not tested. It never sends a delete request.
- The test of wrong passwords needs `SQRT_A_USER` and `SQRT_B_USER`, to be sure that it never uses user A's account.
- In scripts, `--confirm-test-server NAME` answers both questions, also the one for `--allow-changes`.
- A finding is **CONFIRMED** only when the attack is proved, such as a calculation the app ran or a system file it returned, seen twice, or when a fact was seen directly, such as a missing header. Otherwise it is **LIKELY**. Reflected cross-site scripting stays LIKELY, because no browser is used.
- **Optional, macOS only:** `./bin/sqrt setup --nuclei` downloads [Nuclei](https://github.com/projectdiscovery/nuclei) (about 47 MB). `sqrt test` then looks for about 30 more exposed files and debug pages. Nuclei is not trusted: macOS seals it, so it can reach only your app, through sqrt, and cannot read your files. What it finds is **LIKELY**. It runs last. Without it, those checks are listed as not tested.
- Server-side request tests work only for an app on this computer, which can call back to sqrt. On a server they are listed as not tested.
- Every input and route that could not be tested is listed with the reason, also after an early stop. A very long list is shortened in the text report, which then says so; `--format html` and `--format json` show all of it.
- Each finding shows the command to repeat it. Use `--only "GET /path"` to test one route, or `--only "flow NAME"` for one skipped step.

## How it protects you

- It never runs the target's code and never calls `npm` or `pip`.
- Archives cannot write outside their temporary folder.
- When you check someone else's app, its scanner settings and ignore files cannot hide findings. Dependency files it leaves out of GitHub's download are fetched separately.
- Every dependency file it recognises must really be read. Otherwise the result says **INCOMPLETE**.
- It never shows or stores a secret it finds, only where it is.
- The scanning engines are pinned and their checksums are verified before every run.

## Privacy

There is no usage tracking, and no code is sent anywhere unless you set up AI review. Then parts of the code go to the service you chose, after keys and passwords are removed as far as they are recognised. Some may be missed. Files that normally hold secrets, such as `.env`, are never sent. If the search for secrets fails, your own code is not sent at all. Package names and versions go to [osv.dev](https://osv.dev) and [deps.dev](https://deps.dev). Your requests also reach npm, PyPI or GitHub when you scan something hosted there, and cisa.gov for the list of flaws used in real attacks.

## Check a release file

There is no release yet. When there is one, each file comes with a checksum and a signed record of how GitHub built it:

```
shasum -a 256 --ignore-missing -c checksums.txt
gh attestation verify sqrt_VERSION_darwin_arm64.tar.gz --repo nguyentrucdn/sqrt
```

The signed record is the stronger check. Someone who could replace a file could also replace its checksum.

## Known limits

- For npm and PyPI packages, the report also names unusual things about a release: it is very new, its publisher is new, its signed build record is gone, an install script has appeared, or its name is one letter away from a popular package. These are reasons to look, not proof.

- deps.dev often lacks very new releases. For npm, the scan then picks the newest known version that fits each dependency and says that versions were estimated. npm may install a newer one, so flaws found this way are marked LIKELY. For PyPI, it checks only the package itself and says **INCOMPLETE**.
- Code rules cover SQL, command and code injection, unsafe deserialization, file paths and server-side requests, within one file at a time. Input that passes through another file is missed.
- Minified files and installed packages (`node_modules`, `site-packages`) are not checked for code flaws. Very large files may take too long, and are then reported as **INCOMPLETE**.
- "Differs from its source" works for npm and PyPI packages whose source is on GitHub. Built files often differ for good reasons, so they are counted but not judged. npm and PyPI verify the signed build record when a package is published; this tool relies on that and does not check the signature again. A match does not prove a package is harmless.
- GitHub allows 60 anonymous requests an hour, which is enough for about 10 to 60 packages.
- For a PyPI release with many wheels, up to 13 are read. The rest are named.
- Signs of theft or hidden code can be avoided by a careful attacker, for example by splitting words or using another language.
- Table rules are read from SQL files. Rules changed in the Supabase or Firebase website are not seen.
- AI review does not look at installed packages, files over 2 MB, or text in files that hold secrets.
- Git history is searched for secrets only in your own app. Installed packages, lock files, images and fonts are not searched for secrets, and archives are not opened.
- These are reported as **INCOMPLETE**: a project without a lock file, requirements without exact versions, dependencies from git, git submodules, and indirect Maven dependencies.
- Unusual ways of listing dependencies may not be recognised. Examples are a custom file name, or code copied in without its package details.
- Links inside archives are skipped.

## Develop

```
go vet ./... && go test -race ./...
go test -tags apps ./test                 # two-user and live tests on sample apps
go test -tags engine ./packs              # tests the code rules, after setup
go test -tags live ./test -parallel 4     # uses real services
```

To add your own rules, put Opengrep rules in `my-pack/rules/*.yml` and questions for the AI in `my-pack/playbooks/*.md`, then scan with `--pack my-pack`. To teach `sqrt access` a web framework, add `my-pack/framework.json`, as in [packs/express](packs/express/framework.json). To describe a new kind of attack, add `my-pack/paths.json`, as in [packs/paths](packs/paths/paths.json). No Go code is needed. See [packs/review](packs/review/playbooks) for examples.

To measure a model on our samples:

```
SQRT_AI_ADDRESS=http://localhost:11434/v1 SQRT_AI_MODEL=qwen3.5:9b go test -tags ai ./test -run AIReview -v -timeout 2h
```

Design and plans are in [docs](docs/README.md). Licence: [MIT](LICENSE).
