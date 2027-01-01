# sqrt

An open-source security scanner. Use it to check **your own app**, or to check **an app before you use it**.

> **Early development.** Today it finds dependencies with known security flaws, packages listed as malicious, leaked secrets, unsafe GitHub Actions, common code flaws in JavaScript, TypeScript and Python, harmful install scripts, planted AI tool files, code that steals keys, and packages that differ from their public source. It does **not** yet check for missing access checks, or what an app does while running. A clean result does not prove an app is harmless. See the [roadmap](docs/roadmap.md).

## Try it

You need Go 1.27 or later, on macOS or Linux.

```
go build -o bin/sqrt ./cmd/sqrt
./bin/sqrt setup
./bin/sqrt scan npm:express@4.17.1
```

You can scan:

```
./bin/sqrt scan ./my-app
./bin/sqrt scan github.com/owner/repo
./bin/sqrt scan npm:name@version
./bin/sqrt scan pypi:name@version
```

Run `./bin/sqrt help` for options. Exit codes: `0` below the chosen risk level, `1` at or above it, `2` failed or incomplete.

## How it protects you

- It never runs the target's code and never calls `npm` or `pip`.
- Archives cannot write outside their temporary folder.
- When you check someone else's app, its scanner settings and ignore files cannot hide findings. Dependency files it leaves out of GitHub's download are fetched separately.
- Every dependency file it recognises must really be read. Otherwise the result says **INCOMPLETE**.
- It never shows or stores a secret it finds, only where it is.
- The scanning engines are pinned and their checksums are verified before every run.

## Privacy

No code is sent anywhere and there is no usage tracking. Package names and versions go to [osv.dev](https://osv.dev) and [deps.dev](https://deps.dev). Your requests also reach npm, PyPI or GitHub when you scan something hosted there, and cisa.gov for the list of flaws used in real attacks.

## Known limits

- deps.dev often lacks very new releases. For npm, the scan then picks the newest known version that fits each dependency and says that versions were estimated. npm may install a newer one, so flaws found this way are marked LIKELY. For PyPI, it checks only the package itself and says **INCOMPLETE**.
- Code rules cover SQL, command and code injection, unsafe deserialization, file paths and server-side requests, within one file at a time. Input that passes through another file is missed.
- Minified files and installed packages (`node_modules`, `site-packages`) are not checked for code flaws. Very large files may take too long, and are then reported as **INCOMPLETE**.
- "Differs from its source" works for npm and PyPI packages whose source is on GitHub. Built files often differ for good reasons, so they are counted but not judged. npm and PyPI verify the signed build record when a package is published; this tool relies on that and does not check the signature again. A match does not prove a package is harmless.
- GitHub allows 60 anonymous requests an hour, which is enough for about 10 to 60 packages.
- For a PyPI release with many wheels, up to 13 are read. The rest are named.
- Signs of theft or hidden code can be avoided by a careful attacker, for example by splitting words or using another language.
- Git history is searched for secrets only in your own app. Installed packages, lock files, images and fonts are not searched for secrets, and archives are not opened.
- These are reported as **INCOMPLETE**: a project without a lock file, requirements without exact versions, dependencies from git, git submodules, and indirect Maven dependencies.
- Unusual ways of listing dependencies may not be recognised. Examples are a custom file name, or code copied in without its package details.
- Links inside archives are skipped. Only one wheel per PyPI release is fetched.

## Develop

```
go vet ./... && go test -race ./...
go test -tags engine ./packs              # tests the code rules, after setup
go test -tags live ./test -parallel 4     # uses real services
```

To add your own rules, put Opengrep rules in `my-pack/rules/*.yml` and scan with `--pack my-pack`.

Design and plans are in [docs](docs/README.md). Licence: [MIT](LICENSE).
