// Package deps finds known-vulnerable and known-malicious dependencies.
package deps

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

const (
	part    = "dependencies"
	kevPart = "known-exploited list"
)

// Runner runs an engine. engine.Manager is the real one.
type Runner interface {
	Run(ctx context.Context, p engine.Pin, workdir string, args ...string) (engine.Output, error)
}

// Check compares a target's dependencies with public lists of known problems.
type Check struct {
	Engine  Runner
	Guard   *guard.Guard
	DepsURL string
	KEVURL  string
}

// New returns a check that uses the public services.
func New(r Runner, g *guard.Guard) Check {
	return Check{
		Engine:  r,
		Guard:   g,
		DepsURL: "https://api.deps.dev",
		KEVURL:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	}
}

// Run reports problems as findings, and anything it could not check as coverage.
func (c Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	work, err := os.MkdirTemp("", "sqrt-deps-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	var findings []model.Finding
	var cov model.Coverage
	if s.Target.Kind == "npm" || s.Target.Kind == "pypi" {
		findings, cov = c.checkPackage(ctx, s, work)
	} else {
		findings, cov = c.checkFolder(ctx, s, mode, work, out)
	}
	cov.Part, cov.Required = part, true
	out.AddCoverage(cov)
	if len(findings) > 0 {
		out.AddCoverage(c.markExploited(ctx, findings))
	}
	for _, f := range findings {
		out.AddFinding(f)
	}
	return nil
}

func failed(err error) model.Coverage {
	return model.Coverage{Status: model.Failed, Detail: err.Error()}
}

// checkPackage checks a published package, which rarely includes a lock file.
func (c Check) checkPackage(ctx context.Context, s *model.Snapshot, work string) ([]model.Finding, model.Coverage) {
	packages, resolveErr := c.resolve(ctx, s.Target)
	bom := filepath.Join(work, "bom.cdx.json")
	if err := writeBOM(bom, packages); err != nil {
		return nil, failed(err)
	}
	findings, err := c.scan(ctx, work, work, true, "-L", bom)
	if err != nil {
		return nil, failed(err)
	}
	for i := range findings {
		findings[i].Location = model.Location{} // the list is ours, not part of the target
	}
	if resolveErr != nil {
		return findings, failed(resolveErr)
	}
	detail := fmt.Sprintf("%d packages checked", len(packages))
	if len(packages) == 1 {
		detail = "1 package checked"
	}
	return findings, model.Coverage{Status: model.Completed, Detail: detail}
}

func (c Check) checkFolder(ctx context.Context, s *model.Snapshot, mode model.Mode, work string, out model.Sink) ([]model.Finding, model.Coverage) {
	findings, err := c.scan(ctx, work, s.Root, true, "--recursive", s.Root)
	none := errors.Is(err, errNoPackages)
	if err != nil && !none {
		return nil, failed(err)
	}
	if mode == model.Own && len(findings) > 0 {
		visible, err := c.scan(ctx, work, s.Root, false, "--recursive", s.Root)
		// If the project's settings cannot be applied, show everything.
		if err == nil || errors.Is(err, errNoPackages) {
			out.AddIgnored(max(0, len(findings)-len(visible)))
			findings = visible
		}
	}
	missing, err := missingLocks(s.Root)
	switch {
	case err != nil:
		return findings, failed(err)
	case missing != "":
		return findings, model.Coverage{Status: model.Failed, Detail: "no lock file: " + missing}
	case none:
		return findings, model.Coverage{Status: model.Completed, Detail: "no dependency files found"}
	}
	return findings, model.Coverage{Status: model.Completed}
}

// scan runs OSV-Scanner. With strict set, the target's own settings cannot hide anything.
func (c Check) scan(ctx context.Context, work, root string, strict bool, target ...string) ([]model.Finding, error) {
	pin, err := engine.PinFor("osv-scanner", runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(work, "run-")
	if err != nil {
		return nil, err
	}
	output := filepath.Join(dir, "result.json")
	args := []string{"scan", "source", "--format", "json", "--output-file", output}
	if strict {
		empty := filepath.Join(dir, "empty.toml")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--no-ignore", "--config", empty)
	}
	got, err := c.Engine.Run(ctx, pin, work, append(args, target...)...)
	if err != nil {
		return nil, err
	}
	switch got.ExitCode {
	case 0, 1: // nothing found, findings
	case 128:
		return nil, errNoPackages
	default:
		return nil, fmt.Errorf("osv-scanner failed with exit code %d: %s", got.ExitCode, lastLine(got.Stderr))
	}
	b, err := os.ReadFile(output)
	if err != nil {
		return nil, fmt.Errorf("osv-scanner gave no result: %w", err)
	}
	return parseOSV(b, root)
}
