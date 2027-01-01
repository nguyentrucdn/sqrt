package deps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sqrt/internal/engine"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

func osvJSON(ids ...string) []byte {
	type group struct {
		IDs         []string `json:"ids"`
		MaxSeverity string   `json:"max_severity"`
	}
	var gs []group
	var vs []map[string]any
	for _, id := range ids {
		gs = append(gs, group{[]string{id}, "5.0"})
		vs = append(vs, map[string]any{"id": id, "summary": "s"})
	}
	b, _ := json.Marshal(map[string]any{"results": []any{map[string]any{
		"source":   map[string]string{"path": "/target/package-lock.json"},
		"packages": []any{map[string]any{"package": map[string]string{"name": "p", "version": "1", "ecosystem": "npm"}, "groups": gs, "vulnerabilities": vs}},
	}}})
	return b
}

func TestParseOSVRealOutput(t *testing.T) {
	b, err := os.ReadFile("testdata/lodash.json")
	if err != nil {
		t.Fatal(err)
	}
	fs, err := parseOSV(b, "/target")
	if err != nil || len(fs) == 0 {
		t.Fatalf("findings %v, error %v", fs, err)
	}
	i := slices.IndexFunc(fs, func(f model.Finding) bool { return f.ID == "GHSA-29mw-wpgm-hmr9" })
	if i < 0 {
		t.Fatal("GHSA-29mw-wpgm-hmr9 is missing")
	}
	f := fs[i]
	if f.Evidence != "lodash 4.17.20 (GHSA-29mw-wpgm-hmr9, CVE-2020-28500)" || f.Severity != model.Medium ||
		f.Confidence != model.Confirmed || f.Class != "E1" || f.Malicious || f.Location.File != "package-lock.json" ||
		f.Title == "" || f.Why == "" || f.Fix == "" || f.Producer != "osv-scanner" {
		t.Errorf("finding = %+v", f)
	}
}

func TestParseOSVSeverity(t *testing.T) {
	for score, want := range map[string]model.Level{"9.8": model.Critical, "9.0": model.Critical, "7.0": model.High, "5.3": model.Medium, "3.1": model.Low, "": model.Medium} {
		b := strings.Replace(string(osvJSON("GHSA-1")), `"5.0"`, `"`+score+`"`, 1)
		fs, err := parseOSV([]byte(b), "/target")
		if err != nil || len(fs) != 1 || fs[0].Severity != want {
			t.Errorf("score %q: %+v, %v; want %s", score, fs, err, want)
			continue
		}
		if strings.Contains(fs[0].Why, "severity not published") != (score == "") {
			t.Errorf("score %q: Why = %q", score, fs[0].Why)
		}
	}
}

func TestParseOSVMalicious(t *testing.T) {
	fs, err := parseOSV(osvJSON("MAL-2026-1"), "/target")
	if err != nil || len(fs) != 1 || !fs[0].Malicious || fs[0].Class != "E2" {
		t.Errorf("findings = %+v, %v", fs, err)
	}
	b := strings.Replace(string(osvJSON("GHSA-1")), `["GHSA-1"]`, `["GHSA-1","MAL-2026-1"]`, 1)
	if fs, _ := parseOSV([]byte(b), "/target"); len(fs) != 1 || !fs[0].Malicious {
		t.Errorf("a grouped MAL- ID was missed: %+v", fs)
	}
	if _, err := parseOSV([]byte("{"), "/target"); err == nil {
		t.Error("accepted broken JSON")
	}
}

// fakeEngine returns its results in order, writing each to the --output-file.
type fakeEngine struct {
	t       *testing.T
	results []result
	calls   [][]string
	bom     string // contents of the -L file, if any
}

type result struct {
	exit int
	json []byte
	err  error
}

func (e *fakeEngine) Run(_ context.Context, _ engine.Pin, _ string, args ...string) (engine.Output, error) {
	e.t.Helper()
	r := e.results[min(len(e.calls), len(e.results)-1)]
	e.calls = append(e.calls, args)
	if i := slices.Index(args, "-L"); i >= 0 {
		b, err := os.ReadFile(args[i+1])
		if err != nil || filepath.Base(args[i+1]) != "bom.cdx.json" {
			e.t.Errorf("-L %s: %v", args[i+1], err)
		}
		e.bom = string(b)
	}
	if i := slices.Index(args, "--config"); i >= 0 {
		if b, err := os.ReadFile(args[i+1]); err != nil || len(b) != 0 {
			e.t.Errorf("--config file = %q, %v; want an empty file", b, err)
		}
	}
	if r.json != nil {
		if err := os.WriteFile(args[slices.Index(args, "--output-file")+1], r.json, 0o600); err != nil {
			e.t.Error(err)
		}
	}
	return engine.Output{ExitCode: r.exit, Stderr: []byte("engine message")}, r.err
}

type sink struct {
	findings []model.Finding
	coverage []model.Coverage
	ignored  int
}

func (s *sink) AddFinding(f model.Finding)   { s.findings = append(s.findings, f) }
func (s *sink) AddCoverage(c model.Coverage) { s.coverage = append(s.coverage, c) }
func (s *sink) AddIgnored(n int)             { s.ignored += n }

func (s *sink) part(t *testing.T, name string) model.Coverage {
	t.Helper()
	i := slices.IndexFunc(s.coverage, func(c model.Coverage) bool { return c.Part == name })
	if i < 0 {
		t.Fatalf("no coverage for %q in %+v", name, s.coverage)
	}
	return s.coverage[i]
}

const kevBody = `{"vulnerabilities":[{"cveID":"CVE-2020-28500"}]}`

// run scans with fake services. An empty deps or kev body makes that service return 404.
func run(t *testing.T, s *model.Snapshot, mode model.Mode, deps, kev string, results ...result) (*sink, *fakeEngine, []string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		body := deps
		if r.URL.Path == "/kev" {
			body = kev
		}
		if body == "" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	e := &fakeEngine{t: t, results: results}
	out := &sink{}
	c := Check{Engine: e, Guard: guard.NewForTest(strings.TrimPrefix(srv.URL, "http://")), DepsURL: srv.URL, KEVURL: srv.URL + "/kev"}
	if err := c.Run(context.Background(), s, mode, out); err != nil {
		t.Fatal(err)
	}
	return out, e, paths
}

func folder(t *testing.T, files map[string]string) *model.Snapshot {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &model.Snapshot{Root: root, Target: model.Target{Kind: "folder", Name: "app"}}
}

const withDeps = `{"dependencies":{"lodash":"4.17.20"}}`

func TestVetPassesAntiSilencingFlags(t *testing.T) {
	s := folder(t, map[string]string{"package-lock.json": "{}"})
	out, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 1, json: osvJSON("GHSA-1")})
	if len(e.calls) != 1 || !slices.Contains(e.calls[0], "--no-ignore") || !slices.Contains(e.calls[0], "--config") || !slices.Contains(e.calls[0], s.Root) {
		t.Errorf("calls = %v", e.calls)
	}
	if len(out.findings) != 1 || out.part(t, "dependencies").Status != model.Completed {
		t.Errorf("result = %+v", out)
	}
}

func TestOwnCountsIgnored(t *testing.T) {
	s := folder(t, map[string]string{"package-lock.json": "{}"})
	out, e, _ := run(t, s, model.Own, "", kevBody, result{exit: 1, json: osvJSON("G-1", "G-2", "G-3")}, result{exit: 1, json: osvJSON("G-1")})
	if len(out.findings) != 1 || out.ignored != 2 {
		t.Errorf("findings %d, ignored %d; want 1, 2", len(out.findings), out.ignored)
	}
	if slices.Contains(e.calls[1], "--no-ignore") || slices.Contains(e.calls[1], "--config") {
		t.Errorf("the second run must respect the project's settings: %v", e.calls[1])
	}
	// The project's settings hide every package file.
	out, _, _ = run(t, s, model.Own, "", kevBody, result{exit: 1, json: osvJSON("G-1", "G-2")}, result{exit: 128})
	if len(out.findings) != 0 || out.ignored != 2 {
		t.Errorf("findings %d, ignored %d; want 0, 2", len(out.findings), out.ignored)
	}
}

const graph = `{"nodes":[{"versionKey":{"system":"NPM","name":"@s/x","version":"1.0.0"}},{"versionKey":{"system":"NPM","name":"lodash","version":"4.17.20"}}]}`

func TestPackageUsesResolvedList(t *testing.T) {
	s := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: "npm", Name: "@s/x", Version: "1.0.0"}}
	out, e, paths := run(t, s, model.Vet, graph, kevBody, result{exit: 1, json: osvJSON("GHSA-1")})
	if !slices.Contains(paths, "/v3/systems/npm/packages/%40s%2Fx/versions/1.0.0:dependencies") {
		t.Errorf("requests = %v", paths)
	}
	for _, want := range []string{`"CycloneDX"`, `"1.5"`, "pkg:npm/%40s/x@1.0.0", "pkg:npm/lodash@4.17.20"} {
		if !strings.Contains(e.bom, want) {
			t.Errorf("list does not contain %s: %s", want, e.bom)
		}
	}
	if strings.Count(e.bom, "1.0.0") != 2 { // once as version, once in the purl
		t.Errorf("the target is listed more than once: %s", e.bom)
	}
	if c := out.part(t, "dependencies"); c.Status != model.Completed || c.Detail != "2 packages checked" {
		t.Errorf("coverage = %+v", c)
	}
	if out.findings[0].Location.File != "" {
		t.Errorf("a temporary file leaked into the location: %q", out.findings[0].Location.File)
	}
}

func TestPackageChecksItself(t *testing.T) {
	s := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: "pypi", Name: "My_Pkg", Version: "1.0"}}
	out, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 1, json: osvJSON("MAL-1")})
	if !strings.Contains(e.bom, "pkg:pypi/my-pkg@1.0") {
		t.Errorf("the target is missing from the list: %s", e.bom)
	}
	c := out.part(t, "dependencies")
	if c.Status != model.Failed || !c.Required || c.Detail != "dependency list not available yet" || len(out.findings) != 1 {
		t.Errorf("coverage = %+v, findings = %+v", c, out.findings)
	}
}

func TestMissingLockFile(t *testing.T) {
	tests := map[string]struct {
		files map[string]string
		want  string // empty means the check completes
	}{
		"none":              {map[string]string{"package.json": withDeps}, "no lock file: package.json"},
		"another folder":    {map[string]string{"a/package.json": withDeps, "b/package.json": withDeps, "b/package-lock.json": "{}"}, "no lock file: a/package.json"},
		"parent has it":     {map[string]string{"package-lock.json": "{}", "a/package.json": withDeps}, ""},
		"yarn":              {map[string]string{"package.json": withDeps, "yarn.lock": ""}, ""},
		"no dependencies":   {map[string]string{"package.json": `{"name":"x"}`}, ""},
		"installed modules": {map[string]string{"package.json": withDeps, "package-lock.json": "{}", "node_modules/x/package.json": withDeps}, ""},
		"hidden by modules": {map[string]string{"node_modules/x/package.json": withDeps}, ""},
		"broken JSON":       {map[string]string{"package.json": "{"}, "no lock file: package.json"},
		"python":            {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n"}, "no lock file: pyproject.toml"},
		"poetry":            {map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\nrequests = \"*\"\n"}, "no lock file: pyproject.toml"},
		"python locked":     {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "uv.lock": ""}, ""},
		"python settings":   {map[string]string{"pyproject.toml": "[tool.black]\nline-length = 88\n"}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			out, _, _ := run(t, folder(t, tt.files), model.Vet, "", kevBody, result{exit: 128})
			c := out.part(t, "dependencies")
			if tt.want == "" && c.Status != model.Completed || tt.want != "" && (c.Status != model.Failed || !c.Required || c.Detail != tt.want) {
				t.Errorf("coverage = %+v; want %q", c, tt.want)
			}
		})
	}
}

func TestNoDependencies(t *testing.T) {
	out, _, _ := run(t, folder(t, map[string]string{"main.c": ""}), model.Vet, "", kevBody, result{exit: 128})
	if c := out.part(t, "dependencies"); c.Status != model.Completed || c.Detail != "no dependency files found" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestEngineFailure(t *testing.T) {
	for name, r := range map[string]result{
		"exit 127":      {exit: 127, json: osvJSON("G-1")},
		"not installed": {err: engine.ErrNotInstalled},
		"no output":     {exit: 1},
		"broken output": {exit: 1, json: []byte("{")},
	} {
		for _, mode := range []model.Mode{model.Own, model.Vet} {
			out, _, _ := run(t, folder(t, map[string]string{"package-lock.json": "{}"}), mode, "", kevBody, r)
			if c := out.part(t, "dependencies"); c.Status != model.Failed || !c.Required || c.Detail == "" {
				t.Errorf("%s, %s: coverage = %+v", name, mode, c)
			}
		}
	}
	// The project's own settings break the second run: keep the full results.
	out, _, _ := run(t, folder(t, map[string]string{"package-lock.json": "{}"}), model.Own, "", kevBody, result{exit: 1, json: osvJSON("G-1")}, result{exit: 127})
	if len(out.findings) != 1 {
		t.Errorf("findings were lost: %+v", out)
	}
}

func TestKnownExploited(t *testing.T) {
	b, err := os.ReadFile("testdata/lodash.json")
	if err != nil {
		t.Fatal(err)
	}
	s := folder(t, map[string]string{"package-lock.json": "{}"})
	exploited := func(out *sink) (n int) {
		for _, f := range out.findings {
			if f.KnownExploited {
				n++
			}
		}
		return n
	}
	out, _, _ := run(t, s, model.Vet, "", kevBody, result{exit: 1, json: b})
	if exploited(out) != 1 || out.part(t, "known-exploited list").Status != model.Completed {
		t.Errorf("exploited = %d, coverage = %+v", exploited(out), out.coverage)
	}
	for _, bad := range []string{"", "{", "{}"} {
		out, _, _ = run(t, s, model.Vet, "", bad, result{exit: 1, json: b})
		if c := out.part(t, "known-exploited list"); exploited(out) != 0 || c.Status != model.Failed || c.Required {
			t.Errorf("body %q: coverage = %+v", bad, c)
		}
	}
}

func TestTitleUsesAnyAdvisoryInTheGroup(t *testing.T) {
	b := `{"results":[{"packages":[{"package":{"name":"p","version":"1"},"groups":[{"ids":["PYSEC-1","GHSA-1"],"max_severity":"5"}],
		"vulnerabilities":[{"id":"PYSEC-1"},{"id":"GHSA-1","summary":"leaks passwords"}]}]}]}`
	fs, err := parseOSV([]byte(b), "/target")
	if err != nil || len(fs) != 1 || fs[0].Title != "p 1: leaks passwords" {
		t.Errorf("findings = %+v, %v", fs, err)
	}
}

func TestSinglePackageWording(t *testing.T) {
	s := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: "npm", Name: "x", Version: "1"}}
	out, _, _ := run(t, s, model.Vet, `{"nodes":[]}`, kevBody, result{exit: 0, json: []byte(`{"results":[]}`)})
	if c := out.part(t, "dependencies"); c.Detail != "1 package checked" {
		t.Errorf("detail = %q", c.Detail)
	}
}
