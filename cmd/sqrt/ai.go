package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/ai"
	"sqrt/internal/ai/provider"
	"sqrt/internal/check/deps"
	"sqrt/internal/check/place"
	"sqrt/internal/core"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/report"
	"sqrt/packs"
)

// aiSettings is saved on this computer. It never holds a key.
type aiSettings struct {
	Kind     string   `json:"kind"`
	Address  string   `json:"address"`
	Model    string   `json:"model"`
	KeyEnv   string   `json:"key_env,omitempty"`
	Projects []string `json:"projects,omitempty"` // own projects that may be sent
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (a app) loadAI() (s aiSettings, ok bool, err error) {
	if a.aiFile == "" {
		return s, false, nil
	}
	b, err := os.ReadFile(a.aiFile)
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil {
		return s, false, fmt.Errorf("the AI settings in %s cannot be read: %w", a.aiFile, err)
	}
	return s, true, nil
}

func (a app) saveAI(s aiSettings) error { return saveSettings(a.aiFile, s) }

// stays reports whether code sent to this service stays on this computer. Ollama
// passes models with "cloud" in their name on to its own servers.
func (s aiSettings) stays(c *guard.AIClient) bool {
	return c.Local() && !strings.Contains(strings.ToLower(s.Model), "cloud")
}

// credential reads the key from the environment.
func (s aiSettings) credential() (c provider.Credential, err error) {
	if s.KeyEnv != "" {
		if c.Key = strings.TrimSpace(os.Getenv(s.KeyEnv)); c.Key == "" {
			return c, fmt.Errorf("the environment variable %s is not set", s.KeyEnv)
		}
		return c, nil
	}
	if s.Kind == provider.Anthropic {
		c.Key = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
		if c.Key == "" {
			c.Token = strings.TrimSpace(os.Getenv("ANTHROPIC_AUTH_TOKEN"))
		}
		if c.Key == "" && c.Token == "" {
			return c, errors.New("neither ANTHROPIC_API_KEY nor ANTHROPIC_AUTH_TOKEN is set")
		}
	}
	return c, nil
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (a app) setupAI(ctx context.Context, args []string, stdout io.Writer) error {
	var service string
	var s aiSettings
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var offline, withNuclei bool
	fs.BoolVar(&withNuclei, "nuclei", false, "")
	fs.BoolVar(&offline, "offline", false, "")
	fs.StringVar(&service, "ai", "", "")
	fs.StringVar(&s.Model, "model", "", "")
	fs.StringVar(&s.KeyEnv, "key-env", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return usageError(err.Error())
	}
	switch {
	case offline && !withNuclei && service == "" && fs.NArg() == 0:
		fmt.Fprintln(stdout, "Downloading lists of known flaws from osv.dev and cisa.gov (about 320 MB).")
		if err := a.data.Update(ctx, a.guard, deps.New(nil, a.guard), "https://osv-vulnerabilities.storage.googleapis.com", func(s string) { fmt.Fprintln(stdout, s) }); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Ready. Scan with --offline, and repeat this every week.")
		return nil
	case withNuclei && len(args) == 1:
		return a.setupNuclei(ctx, stdout)
	case withNuclei || fs.NArg() > 0 || service == "":
		return usageError("use: sqrt setup, sqrt setup --offline, sqrt setup --nuclei, or sqrt setup --ai SERVICE")
	case s.KeyEnv != "" && !envName.MatchString(s.KeyEnv): // it may be the key itself, so it is not repeated
		return usageError("--key-env takes the name of an environment variable, not the key")
	case service == "off":
		if err := os.Remove(a.aiFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintln(stdout, "AI review is off.")
		return nil
	case service == provider.Anthropic:
		s.Kind, s.Address = provider.Anthropic, provider.AnthropicURL
		if s.Model == "" {
			s.Model = provider.DefaultModel
		}
	default:
		s.Kind, s.Address = provider.Compatible, service
		if s.Model == "" {
			return usageError("choose a model with --model")
		}
	}
	c, err := guard.AI(s.Address)
	if err != nil {
		return usageError(err.Error())
	}
	if s.stays(c) {
		fmt.Fprintf(stdout, "AI review will use %s at %s. That is a program on this computer.\nIf it passes requests on to another service, parts of your code go there too.\n", report.Clean(s.Model), report.Clean(s.Address))
		fmt.Fprint(stdout, "Give the model a context of at least 32,000 tokens. For Ollama, start it with OLLAMA_CONTEXT_LENGTH=32768.\n")
	} else {
		fmt.Fprintf(stdout, `AI review will use %s at %s.

With AI review on:
  - Parts of the code you scan are sent to that service, and you pay for its use.
  - Keys and passwords are removed first as far as they are recognised. Some may be missed.
  - That service's own rules decide how long it keeps what you send.
  - You are asked once more for each of your own projects.
`, report.Clean(s.Model), report.Clean(s.Address))
		if s.Model == provider.DefaultModel {
			fmt.Fprintln(stdout, "  - This model needs an account that allows keeping data for 30 days.")
		}
		yes, err := a.ask(ctx, stdout, "\nDo you agree? Type yes: ")
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("nothing was changed")
		}
	}
	if err := a.saveAI(s); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "AI review is ready. Skip it for one scan with --ai off.")
	if _, err := s.credential(); err != nil {
		fmt.Fprintf(stdout, "Before you scan: %s.\n", err)
	}
	return nil
}

// ask waits for an answer. Only "yes" or "y" counts.
func (a app) ask(ctx context.Context, w io.Writer, question string) (bool, error) {
	s, err := a.line(ctx, w, question)
	return s == "yes" || s == "y", err
}

// line waits for one line, and returns it in lower case. It reads no further, so
// that another question can follow.
func (a app) line(ctx context.Context, w io.Writer, question string) (string, error) {
	fmt.Fprint(w, question)
	answer := make(chan string, 1)
	go func() {
		var line []byte
		for b := make([]byte, 1); len(line) < 1000; {
			n, err := a.stdin.Read(b)
			if n == 1 && b[0] != '\n' {
				line = append(line, b[0])
			} else if n == 1 || err != nil {
				break
			}
		}
		answer <- string(line)
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("stopped")
	case s := <-answer:
		return strings.ToLower(strings.TrimSpace(s)), nil
	}
}

// skipped is a reviewer that only says why there was no review.
type skipped string

func (s skipped) Review(_ context.Context, _ *model.Snapshot, _ model.Mode, _ model.ScanResult, out model.Sink) error {
	out.AddCoverage(model.Coverage{Part: "AI review", Status: model.Skipped, Detail: string(s)})
	return nil
}

// inside reports whether a folder belongs to the target, which may not choose its own rules.
func inside(root, dir string) bool {
	real, err := filepath.Abs(dir)
	if err == nil {
		real, err = filepath.EvalSymlinks(real)
	}
	return err == nil && place.Relative(root, real) != ""
}

// reviewer returns the AI review to run, and the model's name if code will be sent to it.
func (a app) reviewer(ctx context.Context, o options, s *model.Snapshot, mode model.Mode, stderr io.Writer) (core.Reviewer, string, error) {
	r, why, err := a.service(ctx, o, s, mode, stderr)
	if err != nil {
		return nil, "", err
	}
	if why != "" {
		return skipped(why), "", nil
	}
	return r, r.Provider.Name(), nil
}

// service returns the AI the user set up, or why it may not be used for this target.
func (a app) service(ctx context.Context, o options, s *model.Snapshot, mode model.Mode, stderr io.Writer) (r ai.Reviewer, why string, err error) {
	if o.ai == "off" {
		return r, "switched off", nil
	}
	set, ok, err := a.loadAI()
	if err != nil {
		return r, "", err
	}
	if !ok {
		if o.ai == "on" {
			return r, "", errors.New("AI review is not set up; run: sqrt setup --ai anthropic")
		}
		return r, "not set up, so only fixed rules looked at this. To add it: sqrt setup --ai anthropic", nil
	}
	client, err := guard.AI(set.Address)
	if err != nil {
		return r, "", err
	}
	if o.offline && !set.stays(client) {
		return r, "not done: " + set.Model + " needs the internet", nil
	}
	cred, err := set.credential()
	if err != nil {
		if o.ai == "on" {
			return r, "", err
		}
		return r, "not done: " + err.Error(), nil
	}
	p, err := provider.New(set.Kind, client, set.Model, cred)
	if err != nil {
		return r, "", err
	}
	for _, dir := range o.packs {
		if inside(s.Root, dir) {
			return r, "not done: the pack " + dir + " is inside the app being checked", nil
		}
	}
	books, err := ai.Playbooks(packs.Builtin, o.packs)
	if err != nil {
		return r, "not done: " + err.Error(), nil
	}
	if (mode == model.Own || s.Target.Kind == "folder") && !set.stays(client) && o.ai != "on" && !slices.Contains(set.Projects, s.Root) {
		if !a.talks {
			return r, "not done: to send parts of this project to " + set.Model + ", add --ai on", nil
		}
		yes, err := a.ask(ctx, stderr, fmt.Sprintf("Send parts of %s to %s for review? Type yes: ", report.Clean(s.Root), report.Clean(set.Model)))
		if err != nil {
			return r, "", err
		}
		if !yes {
			return r, "not done: you chose not to send this project", nil
		}
		set.Projects = append(set.Projects, s.Root)
		if err := a.saveAI(set); err != nil {
			return r, "", err
		}
	}
	r = ai.Reviewer{Provider: p, Books: books, Tokens: o.tokens, Together: 4}
	if client.Local() {
		r.Together = 1 // one computer answers no faster when asked twice
	}
	if a.talks {
		fmt.Fprintf(stderr, "Scanning, then asking %s. This can take some minutes.\n", report.Clean(set.Model))
		r.Done = func(title string) { fmt.Fprintf(stderr, "AI review finished: %s\n", report.Clean(title)) }
	}
	return r, "", nil
}
