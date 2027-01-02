package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"

	"sqrt/internal/access"
	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/nuclei"
	"sqrt/internal/seal"
)

// nucleiFunc looks for exposed files with Nuclei, as nuclei.Run does.
type nucleiFunc func(context.Context, guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error)

// canSeal says whether Nuclei can be sealed on this kind of computer.
const canSeal = runtime.GOOS == "darwin"

// sealedNuclei runs the copy of Nuclei that sqrt setup --nuclei installed.
func sealedNuclei(m engine.Manager) nucleiFunc {
	return func(ctx context.Context, send guard.SendFunc) ([]model.Finding, map[string]nuclei.Note, error) {
		if !canSeal {
			return nil, nil, seal.ErrUnavailable
		}
		pin, err := engine.Nuclei(runtime.GOOS, runtime.GOARCH)
		if err != nil {
			return nil, nil, err
		}
		program, err := m.Program(pin)
		if err != nil {
			return nil, nil, err
		}
		return nuclei.Run(ctx, program, send)
	}
}

const nucleiText = `This downloads Nuclei (about %d MB), a scanner by ProjectDiscovery, from GitHub and checks it.
sqrt test uses it to look for about 30 more exposed files and debug pages.
It runs sealed by macOS: it can reach only the app under test, through sqrt, and cannot read your files.

`

func (a app) setupNuclei(ctx context.Context, stdout io.Writer) error {
	if !canSeal {
		return errors.New("Nuclei runs only sealed, which works only on macOS so far. sqrt test works without it")
	}
	p, err := engine.Nuclei(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, nucleiText, p.MB)
	if err := a.install(ctx, p); err != nil {
		return fmt.Errorf("install %s: %w", p.Name, err)
	}
	fmt.Fprintf(stdout, "Ready: %s %s\n", p.Name, p.Version)
	return nil
}

// runNuclei adds what Nuclei finds, without a login, and says what it could not test.
func (c attackTest) runNuclei(ctx context.Context, out model.Sink) {
	skip := func(why string) {
		out.AddCoverage(model.Coverage{Part: "not tested", Status: model.Skipped, Detail: "more exposed files and debug pages: " + why})
	}
	if c.nuclei == nil {
		skip(addNuclei)
		return
	}
	var mu sync.Mutex // Nuclei asks for more than one page at once
	found, not, err := c.nuclei(ctx, func(ctx context.Context, method, path string, headers map[string]string, body []byte, max int64) (guard.AppReply, error) {
		r, err := c.client.Send(ctx, method, path, headers, body, max)
		mu.Lock()
		defer mu.Unlock()
		c.log(fmt.Sprintf("%-5s %s: %d", method, access.WithoutQuery(path), r.Status))
		return r, err
	})
	switch {
	case ctx.Err() != nil:
		skip("the run was interrupted")
		return
	case errors.Is(err, engine.ErrNotInstalled):
		skip(addNuclei)
		return
	case errors.Is(err, seal.ErrUnavailable) && !canSeal:
		skip("Nuclei could not be sealed, which works only on macOS so far, so it was not run")
		return
	case errors.Is(err, seal.ErrUnavailable):
		skip("Nuclei could not be sealed on this computer, so it was not run")
		return
	case err != nil:
		skip("Nuclei gave no result: " + err.Error())
		return
	}
	for _, f := range found {
		out.AddFinding(f)
	}
	// By reason, because one reason often holds for all. Titles would read like findings.
	checks := map[string][]string{}
	for _, id := range slices.Sorted(maps.Keys(not)) {
		checks[not[id].Reason] = append(checks[not[id].Reason], id)
	}
	for _, why := range slices.Sorted(maps.Keys(checks)) {
		skip(why + " (" + strings.Join(checks[why], ", ") + ")")
	}
	detail := "looked for known exposed files and debug pages with nuclei " + engine.NucleiVersion
	if len(not) > 0 {
		detail += fmt.Sprintf(". %d could not be judged", len(not))
	}
	out.AddCoverage(model.Coverage{Part: "exposed files", Status: model.Completed, Detail: detail})
}

const addNuclei = "Nuclei is not installed. To add it: sqrt setup --nuclei"
