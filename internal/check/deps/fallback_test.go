package deps

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// scanNew checks npm package new@1.0.0, which deps.dev does not know.
func scanNew(t *testing.T, kind string, bodies map[string]string) (model.Coverage, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.EscapedPath()]
		if !ok {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	e, out := &fakeEngine{t: t, results: []result{{exit: 128}}}, &sink{}
	c := Check{Engine: e, Guard: guard.NewForTest(strings.TrimPrefix(srv.URL, "http://")), DepsURL: srv.URL, KEVURL: srv.URL + "/kev", NPMURL: srv.URL + "/npm"}
	s := &model.Snapshot{Root: t.TempDir(), Target: model.Target{Kind: kind, Name: "new", Version: "1.0.0"}}
	if err := c.Run(context.Background(), s, model.Vet, out); err != nil {
		t.Fatal(err)
	}
	return out.part(t, "dependencies"), e.bom
}

func versions(list ...string) string {
	var b []string
	for _, v := range list {
		b = append(b, fmt.Sprintf(`{"versionKey":{"version":%q}}`, v))
	}
	return `{"versions":[` + strings.Join(b, ",") + `]}`
}

func nodes(list ...string) string {
	var b []string
	for _, p := range list {
		i := strings.LastIndex(p, "@")
		b = append(b, fmt.Sprintf(`{"versionKey":{"name":%q,"version":%q}}`, p[:i], p[i+1:]))
	}
	return `{"nodes":[` + strings.Join(b, ",") + `]}`
}

const api = "/v3/systems/npm/packages/"

func known() map[string]string {
	return map[string]string{
		"/npm/new/1.0.0": `{"dependencies":{"a":"^1.0.0","short":"npm:@s/b@~2.0"},"peerDependencies":{"p":"*","maybe":"*"},"peerDependenciesMeta":{"maybe":{"optional":true}}}`,
		api + "a":        versions("1.0.0", "1.5.0", "2.0.0"), api + "a/versions/1.5.0:dependencies": nodes("a@1.5.0", "deep@0.1.0"),
		api + "%40s%2Fb": versions("2.0.7", "2.1.0"), api + "%40s%2Fb/versions/2.0.7:dependencies": nodes("@s/b@2.0.7", "deep@0.1.0"),
		api + "p": versions("3.0.0"), api + "p/versions/3.0.0:dependencies": nodes("p@3.0.0"),
	}
}

func TestEstimatesNewRelease(t *testing.T) {
	c, bom := scanNew(t, "npm", known())
	if c.Status != model.Completed || c.Detail != "5 packages checked; exact versions were estimated" {
		t.Errorf("coverage = %+v", c)
	}
	for _, want := range []string{"pkg:npm/new@1.0.0", "pkg:npm/a@1.5.0", "pkg:npm/%40s/b@2.0.7", "pkg:npm/p@3.0.0", "pkg:npm/deep@0.1.0"} {
		if strings.Count(bom, `"`+want+`"`) != 1 {
			t.Errorf("want %s once in %s", want, bom)
		}
	}
}

// A dependency can be as new as the package itself. Two may also need each other.
func TestEstimatesNewDependencies(t *testing.T) {
	b := known()
	delete(b, api+"a/versions/1.5.0:dependencies")
	b["/npm/a/1.5.0"] = `{"dependencies":{"new":"^1.0.0","c":"1"}}`
	b[api+"new"] = versions("1.0.0")
	b[api+"c"], b[api+"c/versions/1.1.0:dependencies"] = versions("1.1.0"), nodes("c@1.1.0", "deeper@4.0.0")
	c, bom := scanNew(t, "npm", b)
	if c.Status != model.Completed || !strings.Contains(bom, "pkg:npm/deeper@4.0.0") || strings.Count(bom, `"pkg:npm/new@1.0.0"`) != 1 {
		t.Errorf("coverage = %+v, list %s", c, bom)
	}
}

func TestEstimateNamesWhatIsMissing(t *testing.T) {
	for name, change := range map[string]func(map[string]string){
		"a: no list":   func(b map[string]string) { delete(b, api+"a/versions/1.5.0:dependencies") },
		"a: unknown":   func(b map[string]string) { delete(b, api+"a") },
		"a: no match":  func(b map[string]string) { b[api+"a"] = versions("2.0.0") },
		"a: git":       func(b map[string]string) { b["/npm/new/1.0.0"] = `{"dependencies":{"a":"git+https://x/y.git"}}` },
		"new: unknown": func(b map[string]string) { delete(b, "/npm/new/1.0.0") },
	} {
		b := known()
		change(b)
		c, bom := scanNew(t, "npm", b)
		pkg, _, _ := strings.Cut(name, ":")
		if c.Status != model.Failed || !c.Required || pkg == "a" && !strings.Contains(c.Detail, "could not check a") {
			t.Errorf("%s: %+v", name, c)
		}
		if !strings.Contains(bom, "pkg:npm/new@1.0.0") || name == "a: unknown" && !strings.Contains(bom, "pkg:npm/p@3.0.0") {
			t.Errorf("%s: the rest was not checked: %s", name, bom)
		}
	}
}

func TestNoEstimateForPyPI(t *testing.T) {
	if c, _ := scanNew(t, "pypi", known()); c.Status != model.Failed || c.Detail != "dependency list not available yet" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestEstimatedFlawsAreNotConfirmed(t *testing.T) {
	list := []model.Finding{newFinding("a", "1.5.0", []string{"G-1"}, "8", "flaw"), newFinding("new", "1.0.0", []string{"G-2"}, "8", "flaw")}
	markEstimated(list, map[pkg]bool{{"npm", "new", "1.0.0"}: true})
	if f := list[0]; f.Confidence != model.Likely || !strings.Contains(f.Why, "npm may install a newer") {
		t.Errorf("%+v", f)
	}
	if list[1].Confidence != model.Confirmed {
		t.Errorf("a version we know for certain was changed: %+v", list[1])
	}
}

func TestErrorsDoNotQuoteLinks(t *testing.T) {
	b := known()
	b["/npm/new/1.0.0"] = `{"dependencies":{"a":"git+https://me:topsecret@github.com/x/y.git"}}`
	if c, _ := scanNew(t, "npm", b); strings.Contains(c.Detail, "topsecret") || !strings.Contains(c.Detail, "estimated") {
		t.Errorf("%+v", c)
	}
	loose, _ := looseRequirements([]byte("git+https://me:topsecret@github.com/x/y.git@v1\nfoo @ https://me:topsecret@x.org/a\n-e git+ssh://topsecret@x/y#egg=bar\n-e topsecret@x\n"))
	if got := strings.Join(loose, ","); got != "a link,foo,bar,an unusual line" {
		t.Errorf("loose = %q", got)
	}
}
