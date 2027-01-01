// Package signals looks at how a package was released. Each sign is ordinary by itself,
// so most are LOW: they are context for the other findings.
package signals

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

const (
	part    = "release signals"
	maxMeta = 60 << 20
	fresh   = 7 * 24 * time.Hour
	young   = 2 * 365 * 24 * time.Hour
	regular = 5 // releases by the same people before a new one stands out
)

//go:embed popular.txt
var popularList string

// Check reads the public release history of a package.
type Check struct {
	Guard           *guard.Guard
	NPMURL, PyPIURL string
	Now             func() time.Time
}

// New returns a check that uses the public registries.
func New(g *guard.Guard) Check {
	return Check{Guard: g, NPMURL: "https://registry.npmjs.org", PyPIURL: "https://pypi.org", Now: time.Now}
}

type release struct {
	version   string
	at        time.Time
	publisher string
	signed    bool // with a build record
	installs  bool // has an install script
}

// Run reports unusual things about the release being checked.
func (c Check) Run(ctx context.Context, s *model.Snapshot, _ model.Mode, out model.Sink) error {
	var history []release
	var err error
	switch s.Target.Kind {
	case "npm":
		history, err = c.npm(ctx, s.Target.Name, s.Target.Version)
	case "pypi":
		history, err = c.pypi(ctx, s.Target.Name)
	default:
		return nil
	}
	if err != nil {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Detail: err.Error()})
		return nil
	}
	slices.SortStableFunc(history, func(a, b release) int { return a.at.Compare(b.at) })
	at := slices.IndexFunc(history, func(r release) bool { return r.version == s.Target.Version })
	if at < 0 {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Detail: "version " + s.Target.Version + " is not in the release history"})
		return nil
	}
	add := func(class, id, title string, level model.Level, evidence, why, fix string) {
		out.AddFinding(model.Finding{ID: id, Class: class, Title: title, Evidence: evidence, Why: why, Fix: fix, Producer: "sqrt", Severity: level, Confidence: model.Confirmed})
	}
	now, this := c.Now(), history[at]
	// A hijacker may publish several versions in a row, so compare with the time before that.
	before := slices.DeleteFunc(slices.Clone(history[:at]), func(r release) bool { return this.at.Sub(r.at) < fresh })
	if age := now.Sub(this.at); now.Sub(history[0].at) < fresh {
		add("E6", "package-is-new", "This package is very new", model.Low, fmt.Sprintf("first released %s", ago(now.Sub(history[0].at))),
			"Harmful packages are often found and removed within days.", "If you are not in a hurry, wait a week. Check that it is the package you meant.")
	} else if age < fresh {
		fix := "If you are not in a hurry, wait a week."
		if len(before) > 0 {
			fix = "If you are not in a hurry, wait a week or use an older version: " + before[len(before)-1].version + "."
		}
		add("E6", "release-is-new", "This version is very new", model.Low, fmt.Sprintf("released %s", ago(age)), "Most hijacked releases are found and removed within days.", fix)
	}
	if len(before) >= regular && this.publisher != "" {
		known := map[string]bool{}
		for _, r := range before {
			known[r.publisher] = true
		}
		if !known[this.publisher] && !known[""] {
			add("E6", "release-new-publisher", "Published by someone new", model.Low, fmt.Sprintf("%s published this version, and none of the %d versions older than a week before it", this.publisher, len(before)),
				"It can be a new member of the team, or someone who took over an account.", "Check the project's site or repository for news about a new maintainer.")
		}
	}
	if recent := before[max(0, len(before)-regular):]; len(recent) == regular && !this.signed && all(recent, func(r release) bool { return r.signed }) {
		add("E6", "release-record-missing", "The signed build record is missing", model.Medium, fmt.Sprintf("the last %d versions from more than a week earlier have one", regular),
			"Those versions show which source and build they came from. In several attacks, the harmful version was published by hand and had no record.", "Use "+before[len(before)-1].version+" until the project explains this.")
	}
	if len(before) >= regular && this.installs && !slices.ContainsFunc(before, func(r release) bool { return r.installs }) {
		add("E6", "release-new-install-script", "An install script appeared in this version", model.Medium, fmt.Sprintf("none of the %d versions older than a week before it had one", len(before)),
			"Attackers who take over a package usually add one, because it runs without anyone using the package.", "Read the script before you install this version.")
	}
	if like := lookalike(s.Target.Kind, s.Target.Name); like != "" && now.Sub(history[0].at) < young {
		add("E4", "name-like-popular", "Its name is almost that of a popular package", model.Medium, s.Target.Name+" looks like "+like,
			"Attackers publish packages under misspelled names and wait for typing mistakes.", "Check that you did not mean "+like+".")
	}
	out.AddCoverage(model.Coverage{Part: part, Status: model.Completed, Detail: fmt.Sprintf("compared with %s from more than a week before it", count(len(before)))})
	return nil
}

func all(rs []release, ok func(release) bool) bool {
	return !slices.ContainsFunc(rs, func(r release) bool { return !ok(r) })
}

func count(n int) string {
	if n == 1 {
		return "1 version"
	}
	return fmt.Sprintf("%d versions", n)
}

func ago(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%d hours ago", max(0, int(d.Hours())))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func (c Check) npm(ctx context.Context, name, version string) ([]release, error) {
	b, err := c.Guard.Get(ctx, c.NPMURL+"/"+strings.Replace(name, "/", "%2F", 1), maxMeta)
	if err != nil {
		return nil, err
	}
	var v struct {
		Time     map[string]any
		Versions map[string]struct {
			User struct{ Name string } `json:"_npmUser"`
			Dist struct{ Attestations json.RawMessage }
			Has  bool `json:"hasInstallScript"`

			Scripts map[string]any
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("the release history of %s cannot be read", name)
	}
	var out []release
	for n, x := range v.Versions {
		s, _ := v.Time[n].(string)
		at, err := time.Parse(time.RFC3339, s)
		if err != nil || strings.Contains(n, "-") && n != version { // test versions often come from other people and tools
			continue
		}
		// Releases by a build service carry the service's name, whoever started it.
		out = append(out, release{version: n, at: at, publisher: x.User.Name, signed: len(x.Dist.Attestations) > 2,
			installs: x.Has || x.Scripts["preinstall"] != nil || x.Scripts["install"] != nil || x.Scripts["postinstall"] != nil})
	}
	return out, nil
}

// pypi has no publisher or script in its history, so only age and name are compared.
func (c Check) pypi(ctx context.Context, name string) ([]release, error) {
	b, err := c.Guard.Get(ctx, c.PyPIURL+"/pypi/"+url.PathEscape(name)+"/json", maxMeta)
	if err != nil {
		return nil, err
	}
	var v struct {
		Releases map[string][]struct {
			At time.Time `json:"upload_time_iso_8601"`
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("the release history of %s cannot be read", name)
	}
	var out []release
	for n, files := range v.Releases {
		if len(files) > 0 {
			out = append(out, release{version: n, at: files[0].At})
		}
	}
	return out, nil
}

// popular returns well-known names of one registry.
func popular(kind string) (names []string) {
	here := ""
	for l := range strings.Lines(popularList) {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "#") {
			here = strings.TrimSpace(l[1:])
		} else if here == kind {
			names = append(names, strings.Fields(l)...)
		}
	}
	return names
}

func flat(s string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(s))
}

// lookalike returns the popular name that a name could be mistaken for.
func lookalike(kind, name string) string {
	all := popular(kind)
	if kind == "pypi" {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(name))
	}
	if strings.HasPrefix(name, "@") || slices.Contains(all, name) {
		return ""
	}
	best := ""
	for _, p := range all {
		if len(p) < 6 { // short names are close to many honest ones
			continue
		}
		if flat(p) == flat(name) || oneApart(p, name) {
			best = cmp.Or(best, p)
		}
	}
	return best
}

// oneApart reports whether one letter was added, left out, changed or swapped with its neighbour.
func oneApart(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	if i == len(a) {
		return false
	}
	return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
