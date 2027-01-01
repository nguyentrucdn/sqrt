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
	fs, _, err := parseOSV(b, "/target")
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
		fs, _, err := parseOSV([]byte(b), "/target")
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
	fs, _, err := parseOSV(osvJSON("MAL-2026-1"), "/target")
	if err != nil || len(fs) != 1 || !fs[0].Malicious || fs[0].Class != "E2" {
		t.Errorf("findings = %+v, %v", fs, err)
	}
	b := strings.Replace(string(osvJSON("GHSA-1")), `["GHSA-1"]`, `["GHSA-1","MAL-2026-1"]`, 1)
	if fs, _, _ := parseOSV([]byte(b), "/target"); len(fs) != 1 || !fs[0].Malicious {
		t.Errorf("a grouped MAL- ID was missed: %+v", fs)
	}
	if _, _, err := parseOSV([]byte("{"), "/target"); err == nil {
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
	exit   int
	json   []byte // "/target" stands for the scanned folder
	err    error
	stderr string
}

func (e *fakeEngine) Run(_ context.Context, _ engine.Pin, _ string, args ...string) (engine.Output, error) {
	e.t.Helper()
	r := e.results[min(len(e.calls), len(e.results)-1)]
	e.calls = append(e.calls, args)
	for _, a := range args {
		if filepath.Base(a) == "bom.cdx.json" {
			b, err := os.ReadFile(a)
			if err != nil {
				e.t.Error(err)
			}
			e.bom = string(b)
		}
	}
	if i := slices.Index(args, "--config"); i >= 0 {
		if b, err := os.ReadFile(args[i+1]); err != nil || len(b) != 0 {
			e.t.Errorf("--config file = %q, %v; want an empty file", b, err)
		}
	}
	if r.json != nil {
		b := r.json
		if i := slices.Index(args, "--recursive"); i >= 0 {
			b = []byte(strings.ReplaceAll(string(b), "/target", args[i+1]))
		}
		if err := os.WriteFile(args[slices.Index(args, "--output-file")+1], b, 0o600); err != nil {
			e.t.Error(err)
		}
	}
	return engine.Output{ExitCode: r.exit, Stderr: []byte(r.stderr + "\nengine message")}, r.err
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

// read is engine output saying each file holds lodash 4.17.20, with no flaws.
func readFrom(files ...string) result {
	var rs []any
	for _, f := range files {
		rs = append(rs, map[string]any{"source": map[string]string{"path": "/target/" + f},
			"packages": []any{map[string]any{"package": map[string]string{"name": "lodash", "version": "4.17.20"}}}})
	}
	b, _ := json.Marshal(map[string]any{"results": rs})
	return result{exit: 0, json: b}
}

// Anything that was not fully checked must say so. A clean, complete result here is the worst bug.
func TestUncheckedDependenciesAreReported(t *testing.T) {
	none := result{exit: 128}
	broken := result{exit: 128, stderr: "Error running javascript/packagelockjson extractor: target/n/package-lock.json: could not extract: bad"}
	tests := map[string]struct {
		files  map[string]string
		engine result
		want   string // empty means the check completes
	}{
		"no lock file":        {map[string]string{"package.json": withDeps}, none, "no lock file: package.json"},
		"lock elsewhere":      {map[string]string{"a/package.json": withDeps, "b/package.json": withDeps, "b/package-lock.json": "x"}, readFrom("b/package-lock.json"), "no lock file: a/package.json"},
		"lock in parent":      {map[string]string{"package-lock.json": "x", "a/package.json": withDeps}, readFrom("package-lock.json"), ""},
		"yarn":                {map[string]string{"package.json": withDeps, "yarn.lock": "x"}, readFrom("yarn.lock"), ""},
		"empty lock":          {map[string]string{"package.json": withDeps, "yarn.lock": ""}, none, "could not read yarn.lock"},
		"broken nested lock":  {map[string]string{"n/package-lock.json": "{"}, broken, "could not read n/package-lock.json"},
		"lock misses a name":  {map[string]string{"package.json": `{"dependencies":{"lodash":"1","minimist":"1"}}`, "package-lock.json": "x"}, readFrom("package-lock.json"), "package-lock.json does not list minimist"},
		"renamed dependency":  {map[string]string{"package.json": `{"dependencies":{"alias":"npm:lodash@4"}}`, "package-lock.json": "x"}, readFrom("package-lock.json"), ""},
		"own workspace":       {map[string]string{"package.json": `{"dependencies":{"lodash":"1","lib":"*"}}`, "lib/package.json": `{"name":"lib"}`, "package-lock.json": "x"}, readFrom("package-lock.json"), ""},
		"from git":            {map[string]string{"package.json": `{"dependencies":{"lodash":"1","y":"github:x/y"}}`, "package-lock.json": "x"}, readFrom("package-lock.json"), "package.json: not from a registry: y"},
		"no dependencies":     {map[string]string{"package.json": `{"name":"x"}`}, none, ""},
		"peer only":           {map[string]string{"package.json": `{"peerDependencies":{"lodash":"4"}}`}, none, "no lock file: package.json"},
		"unreadable JSON":     {map[string]string{"package.json": "{"}, none, "no lock file: package.json"},
		"installed modules":   {map[string]string{"node_modules/x/package.json": withDeps}, none, ""},
		"python":              {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n"}, none, "no lock file: pyproject.toml"},
		"python comment":      {map[string]string{"pyproject.toml": "[project]\ndependencies = [ # main\n  \"requests\",\n]\n"}, none, "no lock file: pyproject.toml"},
		"python optional":     {map[string]string{"pyproject.toml": "[project.optional-dependencies]\ndev = [\"x\"]\n"}, none, "no lock file: pyproject.toml"},
		"python groups":       {map[string]string{"pyproject.toml": "[dependency-groups]\ndev = [\"x\"]\n"}, none, "no lock file: pyproject.toml"},
		"poetry":              {map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\nrequests = \"*\"\n"}, none, "no lock file: pyproject.toml"},
		"python locked":       {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "uv.lock": "x"}, readFrom("uv.lock"), ""},
		"python settings":     {map[string]string{"pyproject.toml": "[tool.black]\nline-length = 88\n"}, none, ""},
		"empty requirements":  {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "requirements.txt": ""}, none, "could not read requirements.txt"},
		"loose requirements":  {map[string]string{"requirements.txt": "# x\nlodash==1\nurllib3>=1.0\nFlask[async]\n"}, readFrom("requirements.txt"), "requirements.txt: no exact version: urllib3, Flask"},
		"pinned requirements": {map[string]string{"requirements.txt": "--index-url x\nlodash==1 ; python_version > '3' --hash=sha256:ab\n"}, readFrom("requirements.txt"), ""},
		"setup.py":            {map[string]string{"setup.py": "setup(install_requires=['x'])"}, none, "no lock file: setup.py"},
		"Pipfile":             {map[string]string{"Pipfile": "[packages]\nx = '*'"}, none, "no lock file: Pipfile"},
		"Cargo":               {map[string]string{"Cargo.toml": "[dependencies]\nx = \"1\""}, none, "no lock file: Cargo.toml"},
		"Gemfile":             {map[string]string{"Gemfile": "gem 'rails'"}, none, "no lock file: Gemfile"},
		"composer":            {map[string]string{"composer.json": `{"require":{"x/y":"1"}}`}, none, "no lock file: composer.json"},
		"gradle":              {map[string]string{"build.gradle.kts": "dependencies { implementation(\"x\") }"}, none, "no lock file: build.gradle.kts"},
		"dotnet":              {map[string]string{"App.csproj": "<PackageReference Include=\"x\" />"}, none, "no lock file: App.csproj"},
		"deno":                {map[string]string{"deno.json": `{"imports":{"x":"npm:x"}}`, "deno.lock": "x"}, none, "no lock file: deno.json"},
		"maven":               {map[string]string{"pom.xml": "<dependency></dependency>"}, readFrom("pom.xml"), "pom.xml: indirect dependencies are not checked"},
		"go":                  {map[string]string{"go.mod": "module x\nrequire y v1.0.0\n"}, readFrom("go.mod"), ""},
		"go unread":           {map[string]string{"go.mod": "module x\nrequire y v1.0.0\n"}, none, "could not read go.mod"},
		"go without any":      {map[string]string{"go.mod": "module x\n"}, none, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			out, _, _ := run(t, folder(t, tt.files), model.Vet, "", kevBody, tt.engine)
			c := out.part(t, "dependencies")
			if tt.want == "" && (c.Status != model.Completed || len(out.coverage) != 1) || tt.want != "" && (c.Status != model.Failed || !c.Required || c.Detail != tt.want) {
				t.Errorf("coverage = %+v; want %q", out.coverage, tt.want)
			}
		})
	}
}

func TestLinkedAndUnreadableFilesAreReported(t *testing.T) {
	s := folder(t, map[string]string{"real.json": withDeps, "yarn.lock": "x", "closed/a": ""})
	if err := os.Symlink("real.json", filepath.Join(s.Root, "package.json")); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(s.Root, "yarn.lock"), 0)
	os.Chmod(filepath.Join(s.Root, "closed"), 0)
	t.Cleanup(func() { os.Chmod(filepath.Join(s.Root, "closed"), 0o700) })
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	out, _, _ := run(t, s, model.Vet, "", kevBody, result{exit: 128})
	var got []string
	for _, c := range out.coverage {
		got = append(got, c.Detail)
	}
	if want := []string{"could not read closed", "link not followed: package.json", "could not read yarn.lock"}; !slices.Equal(got, want) {
		t.Errorf("coverage = %q; want %q", got, want)
	}
}

func TestLooseVersionIsNotConfirmed(t *testing.T) {
	b := strings.ReplaceAll(strings.Replace(string(osvJSON("G-1")), "package-lock.json", "requirements.txt", 1), `"name":"p"`, `"name":"urllib3"`)
	out, _, _ := run(t, folder(t, map[string]string{"requirements.txt": "urllib3>=1\n"}), model.Vet, "", kevBody, result{exit: 1, json: []byte(b)})
	if len(out.findings) != 1 || out.findings[0].Confidence != model.Likely {
		t.Errorf("findings = %+v", out.findings)
	}
}

func TestUnusualRequirementFilesAreScanned(t *testing.T) {
	s := folder(t, map[string]string{"requirements/base.txt": "x==1\n", "dev-reqs.txt": "x==1\n", "requirements.txt": "x==1\n", "notes.txt": "hello"})
	_, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 128})
	args := strings.Join(e.calls[0], " ")
	for _, f := range []string{"requirements/base.txt", "dev-reqs.txt"} {
		if !strings.Contains(args, "-L requirements.txt:"+filepath.Join(s.Root, f)) {
			t.Errorf("%s was not passed to the engine: %s", f, args)
		}
	}
	if strings.Count(args, "-L ") != 2 {
		t.Errorf("unexpected extra files: %s", args)
	}
}

func TestRequirementsCannotReadOutsideTheTarget(t *testing.T) {
	for _, line := range []string{"-r ../../creds", "--requirement=../x", "-c../x", "-r sub/../../x", "-r /etc/passwd", "-r file:///etc/passwd", "-r \\\n ../x", "-r inner.in"} {
		s := folder(t, map[string]string{"requirements.txt": "x==1\n" + line + "\n", "inner.in": "-r ../secret"})
		out, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 128})
		if c := out.part(t, "dependencies"); len(e.calls) != 0 || c.Status != model.Failed || !strings.Contains(c.Detail, "outside") {
			t.Errorf("%q: %d engine runs, coverage %+v", line, len(e.calls), c)
		}
	}
	s := folder(t, map[string]string{"requirements.txt": "-r inner.in\n", "inner.in": "x==1\n-r requirements.txt"})
	if _, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 128}); len(e.calls) != 1 {
		t.Error("a harmless include stopped the scan")
	}
}

func TestInstalledModulesAreChecked(t *testing.T) {
	s := folder(t, map[string]string{
		"node_modules/evil/package.json":                `{"name":"evil","version":"6.6.6"}`,
		"node_modules/@s/y/node_modules/z/package.json": `{"name":"z","version":"1.0.0"}`,
		"node_modules/evil/test/package.json":           `{"name":"not-installed","version":"1.0.0"}`,
		"node_modules/evil/package-lock.json":           "{}",
	})
	out, e, _ := run(t, s, model.Vet, "", kevBody, result{exit: 1, json: []byte(strings.NewReplacer("/target/package-lock.json", "/elsewhere/bom.cdx.json", `"name":"p","version":"1"`, `"name":"evil","version":"6.6.6"`, `"version":"1"`, `"version":"6.6.6"`, `"name":"p"`, `"name":"evil"`).Replace(string(osvJSON("MAL-1"))))})
	if !strings.Contains(e.bom, "pkg:npm/evil@6.6.6") || !strings.Contains(e.bom, "pkg:npm/z@1.0.0") || strings.Contains(e.bom, "not-installed") {
		t.Errorf("list = %s", e.bom)
	}
	if len(out.findings) != 1 || out.findings[0].Location.File != "node_modules/evil/package.json" {
		t.Errorf("findings = %+v", out.findings)
	}
	if !strings.Contains(strings.Join(e.calls[0], " "), "-L package-lock.json:"+filepath.Join(s.Root, "node_modules/evil/package-lock.json")) {
		t.Errorf("the engine skips node_modules, so its lock files must be passed: %v", e.calls[0])
	}
}

func TestBundledPackagesAreChecked(t *testing.T) {
	s := folder(t, map[string]string{"package/node_modules/hidden/package.json": `{"name":"hidden","version":"2.0.0"}`, "package/npm-shrinkwrap.json": "{}"})
	s.Target = model.Target{Kind: "npm", Name: "x", Version: "1.0.0"}
	deps := `{"nodes":[{"versionKey":{"name":"npm>6.14.0>@s/tar","version":"4.0.0"}}]}`
	_, e, _ := run(t, s, model.Vet, deps, kevBody, result{exit: 0, json: []byte(`{}`)})
	if !strings.Contains(e.bom, "pkg:npm/%40s/tar@4.0.0") || !strings.Contains(e.bom, "pkg:npm/hidden@2.0.0") || strings.Contains(e.bom, "6.14.0") {
		t.Errorf("list = %s", e.bom)
	}
	if !strings.Contains(strings.Join(e.calls[0], " "), "-L package-lock.json:"+filepath.Join(s.Root, "package/npm-shrinkwrap.json")) {
		t.Errorf("npm-shrinkwrap.json was not passed: %v", e.calls[0])
	}
}

func TestEngineNeverResolvesOrBuilds(t *testing.T) {
	pkg := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: "npm", Name: "x", Version: "1"}}
	for _, s := range []*model.Snapshot{pkg, folder(t, map[string]string{"package-lock.json": "{}"})} {
		_, e, _ := run(t, s, model.Own, `{}`, kevBody, result{exit: 1, json: osvJSON("G-1")})
		for i, call := range e.calls {
			for _, flag := range []string{"--no-resolve", "--no-call-analysis=go", "--all-packages"} {
				if !slices.Contains(call, flag) {
					t.Errorf("%s run %d lacks %s", s.Target.Kind, i, flag)
				}
			}
		}
		if !slices.Contains(e.calls[0], "--no-ignore") || !slices.Contains(e.calls[0], "--config") {
			t.Errorf("%s: the target's settings are not overridden", s.Target.Kind)
		}
	}
}

func TestIncompleteDependencyList(t *testing.T) {
	s := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: "npm", Name: "x", Version: "1"}}
	out, _, _ := run(t, s, model.Vet, `{"nodes":[],"error":"could not resolve y"}`, kevBody, result{exit: 0, json: []byte(`{}`)})
	if c := out.part(t, "dependencies"); c.Status != model.Failed || !strings.Contains(c.Detail, "could not resolve y") {
		t.Errorf("coverage = %+v", c)
	}
}

func TestRemovesTemporaryFiles(t *testing.T) {
	s := folder(t, map[string]string{"package-lock.json": "{}"})
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	run(t, s, model.Own, "", kevBody, result{exit: 1, json: osvJSON("G-1")})
	if es, _ := os.ReadDir(tmp); len(es) != 0 {
		t.Errorf("left behind: %v", es)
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
	fs, _, err := parseOSV([]byte(b), "/target")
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
