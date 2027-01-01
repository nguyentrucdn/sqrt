# Go, Python and Rust for the scanner

Research date: 2027-01-01. Question: which language should the scanner's main program use? The scanning engines stay separate programs whichever we choose.

† marks figures from news or search summaries that I could not confirm at the original source.

## 1. Recommendation

**Go, with moderate confidence.** It is the best balance of safe file handling, easy distribution and development effort for this tool. **Python is a sensible alternative** if the maintainers know it much better. **Rust is the strongest technically in some areas**, but costs more development effort than this project appears to need.

None of the three is a wrong choice. Detection quality will depend far more on the rules, engines and testing.

## 2. What the program does

It downloads untrusted files, unpacks them, runs several engines, calls an AI service, merges results and writes reports. Most scan time will probably be spent in the engines and waiting for AI, so raw language speed matters little (inference, not measured).

## 3. Comparison

| Need | Go | Python | Rust |
|---|---|---|---|
| **Unpacking hostile files** | `os.Root` blocks `..` and symlink escapes | Built-in archive module warns against untrusted files without inspection | Memory-safe; archive handling depends on the library |
| **Memory safety** | Strong, though data races can still corrupt results | Strong in Python code; some packages use C | Strongest, including data races in safe code |
| **Build-time attack risk** | Fetching and building do not run dependency code | Source packages can run code at install | Dependencies' build scripts run during a build |
| **Installing our program** | One file | Needs Python or a bundling tool | One file |
| **AI support** | Official Anthropic and OpenAI SDKs | Official SDKs and the widest choice | Official Anthropic SDK in beta |
| **MCP SDK** | Tier 1 | Tier 1 | Tier 1 |
| **Analysing JavaScript ourselves** | Weaker | Weaker | **Best:** Oxc and SWC |
| **Possible contributors** | 16.5% of surveyed developers† | **58.0%** | 18.0%† |
| **Development effort** (my judgement) | Medium | **Lowest** | Highest |

Sources: [Go os.Root](https://go.dev/blog/osroot), [Go supply chain](https://go.dev/blog/supply-chain), [Python tarfile](https://docs.python.org/3/library/tarfile.html), [Cargo build scripts](https://doc.rust-lang.org/cargo/reference/build-scripts.html), [Claude SDKs](https://platform.claude.com/docs/en/cli-sdks-libraries/overview), [MCP SDKs](https://modelcontextprotocol.io/docs/2026-07-28/sdk.md), [Stack Overflow 2026](https://survey.stackoverflow.co/2026), [Oxc](https://oxc.rs/docs/guide/usage/parser).

## 4. Findings that matter most

**No language removes file-handling bugs.** Python's archive filter had a flaw that allowed writing outside the target folder ([CVE-2025-4517](https://nvd.nist.gov/vuln/detail/CVE-2025-4517))†. A Rust archive library could be tricked into extracting hidden files ([CVE-2025-62518](https://nvd.nist.gov/vuln/detail/CVE-2025-62518))†. `os.Root` has limits too: it does not stop mount-point traversal, and we must still limit size and file count.

**The single-file advantage is smaller than first claimed.** The engines must be downloaded anyway. On an Apple Silicon Mac today:

| Engine | Main language | Download |
|---|---|---|
| Opengrep 2.3.0 | OCaml | 175.8 MB |
| OSV-Scanner 2.8.1 | Go | 60.4 MB |
| zizmor 1.34.0 | Rust | 9.5 MB (compressed) |
| Gitleaks 8.30.1 | Go | 7.9 MB (compressed) |

That is about 254 MB with any language. Go still avoids adding a Python runtime and its packages.

**The ecosystem argument is real but partial.** Two of project 1's four engines are in Go. Nuclei and Trivy, possible later engines, are Go too. They would still run as separate programs by default.

**GuardDog already covers part of our plan.** [DataDog's GuardDog](https://github.com/DataDog/guarddog) is a Python tool under Apache-2.0 that detects malicious npm and PyPI packages, including install-time code execution and data theft. It uses Semgrep-format rules. We should try reusing its rules through Opengrep instead of rewriting them, after checking compatibility and each rule's licence. Its README supports Windows only through Docker, which illustrates the distribution problem.

**Our distinct value** is therefore package-to-source comparison, attack paths, the evidence-checked AI investigator and plain-language results. I have not surveyed every competing tool.

## 5. What would change the choice

- **Choose Python** if you or the main contributors know it well and not Go, or if AI experimentation becomes the main focus.
- **Choose Rust** if we decide to build our own JavaScript analysis engine instead of using Opengrep.
- **Stay with Go** if the tool remains a coordinator of engines that should be easy to run anywhere.

## 6. Limits

- No speed test was run: Go and Rust are not installed on this machine. Python 3.13, Node 24 and Docker are.
- Most "Go vs Rust" benchmarks found were weak blog posts, so their numbers are not used.
- Survey figures describe general developers, not security contributors.
