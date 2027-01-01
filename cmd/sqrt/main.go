// Command sqrt checks an app for security problems.
package main

import (
	"context"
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

	"sqrt/internal/check/agentfiles"
	"sqrt/internal/check/code"
	"sqrt/internal/check/deps"
	"sqrt/internal/check/install"
	"sqrt/internal/check/pipelines"
	"sqrt/internal/check/secrets"
	"sqrt/internal/check/sourcematch"
	"sqrt/internal/core"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/report"
	"sqrt/internal/source"
)

const version = "0.1.0-dev"

const usage = `Usage:
  sqrt scan <target> [options]   check an app
  sqrt setup                     install the scanning engines
  sqrt version                   show the version

Targets:
  ./my-app                 a folder on this computer
  github.com/owner/repo    a public GitHub repository
  npm:name[@version]       an npm package
  pypi:name[@version]      a PyPI package

Options:
  --mode own|vet           your own app, or one you may use (default: own for folders, vet for the rest)
  --fail-on LEVEL          exit with 1 at low, medium, high or critical (default: high)
  --format text|json       output format (default: text)
  --output FILE            write the report to a file
  --pack FOLDER            also use the rules in FOLDER/rules/*.yml (can be repeated)

Exit codes: 0 below the --fail-on level, 1 at or above it, 2 failed or incomplete.
`

const setupText = `This downloads four scanning engines (about 250 MB) from GitHub and checks each one.

When you scan, package names and versions are sent to:
  osv.dev      to look up known flaws
  deps.dev     to list a package's dependencies
  npm, PyPI or GitHub, when you scan something hosted there
The list of flaws used in real attacks comes from cisa.gov. No code is sent anywhere.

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
	g := guard.New()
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
		},
		code:    func(packs []string) core.Check { return code.Check{Engine: m, Packs: packs} },
		guard:   g,
		install: m.Install,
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
		code, err = a.scan(ctx, args, stdout)
	case "setup":
		err = a.setup(ctx, stdout)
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
	target, mode, failOn, format, output string
	packs                                []string
}

func parseScan(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.mode, "mode", "", "")
	fs.StringVar(&o.failOn, "fail-on", "high", "")
	fs.StringVar(&o.format, "format", "text", "")
	fs.StringVar(&o.output, "output", "", "")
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
	if len(targets) != 1 {
		return o, usageError("give one target to scan")
	}
	o.target = targets[0]
	for _, c := range []struct {
		name, value string
		allowed     []string
	}{
		{"mode", o.mode, []string{"", "own", "vet"}},
		{"fail-on", o.failOn, []string{"low", "medium", "high", "critical"}},
		{"format", o.format, []string{"text", "json"}},
	} {
		if !slices.Contains(c.allowed, c.value) {
			return o, usageError(fmt.Sprintf("--%s cannot be %q", c.name, c.value))
		}
	}
	return o, nil
}

func (a app) scan(ctx context.Context, args []string, stdout io.Writer) (code int, err error) {
	o, err := parseScan(args)
	if err != nil {
		return exitFailed, err
	}
	src, err := source.Find(o.target, a.sources)
	if err != nil {
		return exitFailed, err
	}
	s, err := src.Acquire(ctx, o.target, a.guard)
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
	if a.code != nil {
		checks["code flaws"] = a.code(o.packs)
	}
	r := core.Scan(ctx, s, mode, checks)
	if ctx.Err() != nil {
		return exitFailed, errors.New("stopped")
	}
	r.Tools = map[string]string{"sqrt": version}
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

func write(r model.ScanResult, o options, stdout io.Writer) error {
	render := report.Terminal
	if o.format == "json" {
		render = report.JSON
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

func (a app) setup(ctx context.Context, stdout io.Writer) error {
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
