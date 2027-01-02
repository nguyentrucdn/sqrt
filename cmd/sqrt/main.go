// Command sqrt checks an app for security problems.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"sqrt/internal/ai"
	"sqrt/internal/check/agentfiles"
	"sqrt/internal/check/code"
	"sqrt/internal/check/dbrules"
	"sqrt/internal/check/deps"
	"sqrt/internal/check/install"
	"sqrt/internal/check/pipelines"
	"sqrt/internal/check/secrets"
	"sqrt/internal/check/signals"
	"sqrt/internal/check/sourcematch"
	"sqrt/internal/check/steer"
	"sqrt/internal/core"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/report"
	"sqrt/internal/source"
	"sqrt/packs"
)

// version is set by the release build.
var version = "0.2.0-dev"

const usage = `Usage:
  sqrt scan <target> [options]   check an app
  sqrt access <folder> --url URL test whether users of your running app can see each other's data
  sqrt test --app <folder> --url URL send harmless attacks to your running app to prove injection flaws
  sqrt setup                     install the scanning engines
  sqrt setup --offline           download lists of known flaws (about 320 MB), to scan without internet
  sqrt setup --nuclei            let sqrt test look for more exposed files (optional, macOS only, about 47 MB)
  sqrt setup --ai SERVICE        let an AI review code too (optional)
  sqrt version                   show the version

Targets:
  ./my-app                 a folder on this computer
  github.com/owner/repo    a public GitHub repository
  npm:name[@version]       an npm package
  pypi:name[@version]      a PyPI package

Options:
  --mode own|vet           your own app, or one you may use (default: own for folders, vet for the rest)
  --fail-on LEVEL          exit with 1 at low, medium, high or critical (default: high)
  --format FORMAT          text, json, html (for a browser) or sarif (for GitHub code scanning)
  --output FILE            write the report to a file
  --pack FOLDER            also use the rules and playbooks in FOLDER (can be repeated)
  --offline                do not use the internet. Only for folders, after sqrt setup --offline
  --ai on|off              use or skip AI review (default: on once set up, after asking)
  --ai-tokens N            limit for AI review in one scan (default: 300000)

Access test (your own app, on this computer or on a test server you control):
  --url URL                its address, such as http://localhost:3000. Without it, only the map is made.
                           For a server, sqrt first asks you to put a small proof file on it
  --confirm-test-server NAME
                           for scripts: says that the app at this name, such as localhost, holds only test data.
                           It also answers the question of --allow-changes, and of --allow-writes
  --refresh                look for new routes and add them to sqrt-access.json
  --allow-writes           for access: also test changes. Use a test database
  --allow-changes          for test: also send requests that can change data (mass
                           assignment, skipped steps, forged webhooks, attempt limit).
                           The last step of each flow, such as a payment, is really sent.
                           Writes are sent twice: as they are, then with an extra field.
                           The changes stay: user A may gain extra rights, forged webhooks
                           are sent, and user B may be locked out. Asks again each time.
                           Use a test database, and reset it before each run
  --only "METHOD /path"    for test: one route, or "flow NAME" for a skipped step

  Two ordinary test users are needed, in environment variables. For each of A and B, set
  SQRT_A_TOKEN, or SQRT_A_COOKIE, or SQRT_A_USER and SQRT_A_PASSWORD.
  The attempt limit needs SQRT_A_USER and SQRT_B_USER, to be sure that they differ.
  SQRT_ADMIN_... is optional and makes the test of admin pages more certain.

AI services, for setup:
  --ai anthropic           Claude, with the key in ANTHROPIC_API_KEY
  --ai ADDRESS             a service with OpenAI's format, such as http://localhost:11434/v1
  --ai off                 forget the AI settings
  --model NAME             the model to use (default for anthropic: claude-opus-5-6)
  --key-env NAME           the environment variable that holds the key

Exit codes: 0 below the --fail-on level, 1 at or above it, 2 failed or incomplete.
`

const setupText = `This downloads four scanning engines (about 250 MB) from GitHub and checks each one.

When you scan, package names and versions are sent to:
  osv.dev      to look up known flaws
  deps.dev     to list a package's dependencies
  npm, PyPI or GitHub, when you scan something hosted there
The list of flaws used in real attacks comes from cisa.gov. No code is sent anywhere, unless you set up AI review.

`

const (
	exitOK = iota
	exitRisk
	exitFailed
)

type app struct {
	sources []source.Source
	checks  map[string]core.Check
	code    func(packs []string) core.Check // the check that takes extra rule packs
	guard   *guard.Guard
	install func(context.Context, engine.Pin) error
	stdin   io.Reader
	talks   bool   // a person can answer questions
	aiFile  string // AI settings; empty for none
	servers string // file with proofs and answers about the apps under test
	server  func(context.Context, string, guard.Proof) (*guard.AppClient, error)
	nuclei  nucleiFunc // optional
	data    deps.Data
	offline func() map[string]core.Check // checks that replace those which need the internet
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cache, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(stderr, "sqrt:", err)
		return exitFailed
	}
	conf, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintln(stderr, "sqrt:", err)
		return exitFailed
	}
	g := guard.New()
	data := deps.Data{Dir: filepath.Join(cache, "sqrt", "offline")}
	m := engine.Manager{Dir: filepath.Join(cache, "sqrt", "engines"), Guard: g}
	a := app{
		sources: source.Default(),
		checks: map[string]core.Check{
			"dependencies":      deps.New(m, g),
			"secrets":           secrets.New(m),
			"build pipelines":   pipelines.Check{Engine: m},
			"install behaviour": install.Check{},
			"AI tool files":     agentfiles.Check{},
			"package source":    sourcematch.New(g),
			"release signals":   signals.New(g),
			"database rules":    dbrules.Check{},
			"text for AI tools": steer.Check{},
		},
		code:    func(packs []string) core.Check { return code.Check{Engine: m, Packs: packs} },
		guard:   g,
		install: m.Install,
		stdin:   os.Stdin,
		talks:   isTerminal(os.Stdin) && isTerminal(os.Stderr),
		aiFile:  filepath.Join(conf, "sqrt", "ai.json"),
		servers: filepath.Join(conf, "sqrt", "servers.json"),
		server:  guard.Server,
		nuclei:  sealedNuclei(m),
		data:    data,
		offline: func() map[string]core.Check {
			local := m
			local.Env = data.Env()
			return map[string]core.Check{"dependencies": deps.New(local, g).WithData(data), "package source": nil, "release signals": nil}
		},
	}
	return a.run(ctx, args, stdout, stderr)
}

func (a app) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	command := ""
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	var err error
	code := exitOK
	switch command {
	case "scan":
		code, err = a.scan(ctx, args, stdout, stderr)
	case "access":
		code, err = a.access(ctx, args, stdout, stderr)
	case "test":
		code, err = a.testApp(ctx, args, stdout, stderr)
	case "setup":
		err = a.setup(ctx, args, stdout)
	case "version", "--version":
		fmt.Fprintln(stdout, "sqrt", version)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
	default:
		err = usageError("choose a command")
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	if err != nil {
		fmt.Fprintln(stderr, "sqrt:", report.Clean(err.Error())) // may quote a target
		if _, ok := err.(usageError); ok {
			fmt.Fprint(stderr, "\n", usage)
		}
		return exitFailed
	}
	return code
}

type usageError string

func (e usageError) Error() string { return string(e) }

type options struct {
	target, mode, failOn, format, output, ai, url, confirm, app, only string

	refresh, writes bool
	changes         bool
	offline         bool
	tokens          int
	packs           []string
}

func parseScan(args []string) (options, error) { return parse("scan", args) }

func parse(command string, args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if command == "access" {
		fs.StringVar(&o.url, "url", "", "")
		fs.StringVar(&o.confirm, "confirm-test-server", "", "")
		fs.BoolVar(&o.refresh, "refresh", false, "")
		fs.BoolVar(&o.writes, "allow-writes", false, "")
	} else if command == "test" {
		fs.StringVar(&o.url, "url", "", "")
		fs.StringVar(&o.confirm, "confirm-test-server", "", "")
		fs.StringVar(&o.app, "app", "", "")
		fs.StringVar(&o.only, "only", "", "")
		fs.BoolVar(&o.refresh, "refresh", false, "")
		fs.BoolVar(&o.changes, "allow-changes", false, "")
	} else {
		fs.StringVar(&o.mode, "mode", "", "")
		fs.BoolVar(&o.offline, "offline", false, "")
	}
	fs.StringVar(&o.failOn, "fail-on", "high", "")
	fs.StringVar(&o.format, "format", "text", "")
	fs.StringVar(&o.output, "output", "", "")
	fs.StringVar(&o.ai, "ai", "", "")
	fs.IntVar(&o.tokens, "ai-tokens", ai.DefaultTokens, "")
	fs.Func("pack", "", func(s string) error { o.packs = append(o.packs, s); return nil })
	var targets []string
	for len(args) > 0 { // flag stops at the first target, so continue after it
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return o, err
		} else if err != nil {
			return o, usageError(err.Error())
		}
		if args = fs.Args(); len(args) > 0 {
			targets, args = append(targets, args[0]), args[1:]
		}
	}
	if command == "test" {
		if len(targets) == 1 && o.app == "" {
			o.app = targets[0] // allow "sqrt test FOLDER --url ..."
			targets = nil
		}
		if len(targets) != 0 {
			return o, usageError("give the app with --app FOLDER")
		}
		if o.app == "" {
			return o, usageError("give the app folder with --app FOLDER")
		}
		o.target = o.app
	} else {
		if len(targets) != 1 {
			return o, usageError("give one target")
		}
		o.target = targets[0]
	}
	for _, c := range []struct {
		name, value string
		allowed     []string
	}{
		{"mode", o.mode, []string{"", "own", "vet"}},
		{"fail-on", o.failOn, []string{"low", "medium", "high", "critical"}},
		{"format", o.format, []string{"text", "json", "html", "sarif"}},
		{"ai", o.ai, []string{"", "on", "off"}},
	} {
		if !slices.Contains(c.allowed, c.value) {
			return o, usageError(fmt.Sprintf("--%s cannot be %q", c.name, c.value))
		}
	}
	if o.tokens < ai.MinTokens {
		return o, usageError(fmt.Sprintf("--ai-tokens must be at least %d", ai.MinTokens))
	}
	return o, nil
}

func (a app) scan(ctx context.Context, args []string, stdout, stderr io.Writer) (code int, err error) {
	o, err := parseScan(args)
	if err != nil {
		return exitFailed, err
	}
	src, err := source.Find(o.target, a.sources)
	if err != nil {
		return exitFailed, err
	}
	g := a.guard
	if o.offline {
		if _, ok := src.(source.Folder); !ok {
			return exitFailed, usageError("--offline works only for a folder on this computer")
		}
		if _, err := a.data.Age(); err != nil {
			return exitFailed, err
		}
		g = guard.Offline()
	}
	s, err := src.Acquire(ctx, o.target, g)
	if err != nil {
		return exitFailed, err
	}
	defer s.Cleanup()
	mode := model.Mode(o.mode)
	if mode == "" {
		mode = source.DefaultMode(s.Target.Kind)
	}
	checks := map[string]core.Check{}
	maps.Copy(checks, a.checks)
	if o.offline {
		for name, c := range a.offline() {
			if checks[name] = c; c == nil {
				delete(checks, name)
			}
		}
	}
	if a.code != nil {
		checks["code flaws"] = a.code(o.packs)
	}
	reviewer, modelName, err := a.reviewer(ctx, o, s, mode, stderr)
	if err != nil {
		return exitFailed, err
	}
	r := core.Scan(ctx, s, mode, checks, reviewer)
	if ctx.Err() != nil {
		return exitFailed, errors.New("stopped")
	}
	rules, err := core.PathRules(packs.Builtin, outside(s.Root, o.packs))
	if err != nil { // a faulty pack must not take our own rules away
		r.Coverage = append(r.Coverage, model.Coverage{Part: "attack paths", Status: model.Skipped, Detail: err.Error()})
		if rules, err = core.PathRules(packs.Builtin, nil); err != nil {
			return exitFailed, err
		}
	}
	core.Connect(&r, rules)
	r.Tools = map[string]string{"sqrt": version}
	for _, p := range o.packs {
		r.Tools["pack "+filepath.Base(filepath.Clean(p))] = packVersion(p)
	}
	if modelName != "" {
		r.Tools["AI model"] = modelName
	}
	if pins, err := engine.All(runtime.GOOS, runtime.GOARCH); err == nil {
		for _, p := range pins {
			r.Tools[p.Name] = p.Version
		}
	}
	if err := write(r, o, stdout); err != nil {
		return exitFailed, err
	}
	return exitCode(r, model.Level(strings.ToUpper(o.failOn))), nil
}

// outside drops packs that belong to the target. The code check reports those.
func outside(root string, dirs []string) []string {
	return slices.DeleteFunc(slices.Clone(dirs), func(d string) bool { return inside(root, d) })
}

func packVersion(dir string) string {
	var p struct{ Version string }
	if b, err := os.ReadFile(filepath.Join(dir, "pack.json")); err != nil || json.Unmarshal(b, &p) != nil || p.Version == "" {
		return "without a version"
	}
	return p.Version
}

func write(r model.ScanResult, o options, stdout io.Writer) error {
	render := map[string]func(io.Writer, model.ScanResult) error{"json": report.JSON, "html": report.HTML, "sarif": report.SARIF}[o.format]
	if render == nil {
		render = report.Terminal
	}
	if o.output == "" {
		return render(stdout, r)
	}
	f, err := os.OpenFile(o.output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(render(f, r), f.Close())
}

func exitCode(r model.ScanResult, failOn model.Level) int {
	switch {
	case len(r.Findings) > 0 && r.Rating.Rank() >= failOn.Rank():
		return exitRisk
	case r.Incomplete:
		return exitFailed
	}
	return exitOK
}

func (a app) setup(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) > 0 {
		return a.setupAI(ctx, args, stdout)
	}
	pins, err := engine.All(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, setupText)
	for _, p := range pins {
		if err := a.install(ctx, p); err != nil {
			return fmt.Errorf("install %s: %w", p.Name, err)
		}
		fmt.Fprintf(stdout, "Ready: %s %s (%d MB)\n", p.Name, p.Version, p.MB)
	}
	return nil
}
