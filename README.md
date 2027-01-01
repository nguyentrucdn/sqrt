# sqrt

An open-source security scanner. Use it to check **your own app**, or to check **an app before you use it**.

> **Early development.** Today it finds dependencies with known security flaws and packages listed as malicious. It does **not** yet check for leaked secrets, unsafe build pipelines, code flaws, harmful install scripts, or what an app does while running. A clean result does not prove an app is harmless. See the [roadmap](docs/roadmap.md).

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
- The scanning engine is pinned and its checksum is verified before every run.

## Privacy

No code is sent anywhere and there is no usage tracking. Package names and versions go to [osv.dev](https://osv.dev) and [deps.dev](https://deps.dev). Your requests also reach npm, PyPI or GitHub when you scan something hosted there, and cisa.gov for the list of flaws used in real attacks.

## Known limits

- A very new release may be missing from deps.dev. The scan then checks only the package itself and says **INCOMPLETE**. In a check on 2027-01-01, releases from the previous two weeks were missing.
- These are reported as **INCOMPLETE**: a project without a lock file, requirements without exact versions, dependencies from git, git submodules, and indirect Maven dependencies.
- Unusual ways of listing dependencies may not be recognised. Examples are a custom file name, or code copied in without its package details.
- Links inside archives are skipped. Only one wheel per PyPI release is fetched.

## Develop

```
go vet ./... && go test -race ./...
go test -tags live ./test -parallel 4     # uses real services
```

Design and plans are in [docs](docs/README.md). Licence: [Apache-2.0](LICENSE).
