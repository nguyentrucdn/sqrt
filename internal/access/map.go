// Package access lists an app's routes and who should be able to use each one.
package access

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// FileName is where the map is kept, in the app's folder.
const FileName = "sqrt-access.json"

const maxMap = 10 << 20

// Who should be able to use a route.
const (
	Public  = "public"
	Login   = "login"
	Owner   = "owner"
	Admin   = "admin"
	Unknown = "unknown"
)

// Route is one thing the app answers to.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"` // with {name} for each parameter
	Who    string `json:"who"`
	// For who = owner: a page or list that shows user A their items, or the full
	// path of one item that belongs to A.
	List    string          `json:"list,omitempty"`
	Example string          `json:"example,omitempty"`
	Body    json.RawMessage `json:"body,omitempty"` // sent only with --allow-writes
	Checks  []string        `json:"checks_found,omitempty"`
	File    string          `json:"file,omitempty"`
	Line    int             `json:"line,omitempty"`
	FoundBy string          `json:"found_by,omitempty"`
}

// Key identifies a route, whatever its parameters are called.
func (r Route) Key() string { return r.Method + " " + parameter.ReplaceAllString(r.Path, "{}") }

// LoginSteps says how to log in to the app.
type LoginSteps struct {
	Path   string            `json:"path"`
	Format string            `json:"format"` // json or form
	Fields map[string]string `json:"fields"` // {user} and {password} are filled in
	Token  string            `json:"token,omitempty"`
}

// Map is what the user checks and corrects.
type Map struct {
	Help      []string    `json:"help"`
	Confirmed bool        `json:"confirmed"`
	Login     *LoginSteps `json:"login,omitempty"`
	Routes    []Route     `json:"routes"`
}

var help = []string{
	"This lists what your app answers to, and a guess of who may use it. Please correct it.",
	"who: public, login (any logged-in user), owner (only the user it belongs to), admin, or unknown (not tested).",
	"For owner, set list to a page where users see their own items, or example to the full path of one item of user A.",
	"Add routes that are missing. Then set confirmed to true, so that proven leaks are reported as CONFIRMED.",
	"Optional login: {\"path\": \"/login\", \"format\": \"json\", \"fields\": {\"email\": \"{user}\", \"password\": \"{password}\"}, \"token\": \"name of the token in the answer, if any\"}.",
	"Never write passwords or tokens in this file.",
}

var (
	parameter = regexp.MustCompile(`\{[^{}/]*\}`)
	method    = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE)$`)
	goodPath  = regexp.MustCompile(`^/[^\s\\#]*$`)
)

func checkPath(p string) error {
	if !goodPath.MatchString(p) || strings.HasPrefix(p, "//") || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return fmt.Errorf("%q is not a path such as /orders/{id}", p)
	}
	return nil
}

// Check finds mistakes in a map.
func (m Map) Check() error {
	if l := m.Login; l != nil {
		if err := checkPath(l.Path); err != nil {
			return fmt.Errorf("login: %w", err)
		}
		if l.Format != "json" && l.Format != "form" {
			return errors.New("login: format must be json or form")
		}
		all := fmt.Sprint(l.Fields)
		if !strings.Contains(all, "{user}") || !strings.Contains(all, "{password}") {
			return errors.New("login: fields must use {user} and {password}, not real values")
		}
	}
	for _, r := range m.Routes {
		if !method.MatchString(r.Method) {
			return fmt.Errorf("%s %s: unknown method", r.Method, r.Path)
		}
		if !slices.Contains([]string{Public, Login, Owner, Admin, Unknown}, r.Who) {
			return fmt.Errorf("%s %s: who must be public, login, owner, admin or unknown", r.Method, r.Path)
		}
		for _, p := range []string{r.Path, cmp.Or(r.List, "/"), cmp.Or(r.Example, "/")} {
			if err := checkPath(p); err != nil {
				return fmt.Errorf("%s %s: %w", r.Method, r.Path, err)
			}
		}
		if parameter.MatchString(r.List) || parameter.MatchString(r.Example) {
			return fmt.Errorf("%s %s: list and example must be real paths, without {names}", r.Method, r.Path)
		}
	}
	return nil
}

// Load reads a map. ok is false if there is none yet.
func Load(file string) (m Map, ok bool, err error) {
	st, err := os.Lstat(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxMap {
		return m, false, fmt.Errorf("%s is not an ordinary file", file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return m, false, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields() // a misspelled name would silently do nothing
	if err := d.Decode(&m); err != nil {
		return m, false, fmt.Errorf("%s: %w", FileName, err)
	}
	if err := m.Check(); err != nil {
		return m, false, fmt.Errorf("%s: %w", FileName, err)
	}
	return m, true, nil
}

// Save writes the map next to the app's code.
func (m Map) Save(file string) error {
	m.Help = help
	if m.Routes == nil {
		m.Routes = []Route{}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(m); err != nil {
		return err
	}
	if st, err := os.Lstat(file); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not an ordinary file", file)
	}
	return os.WriteFile(file, b.Bytes(), 0o644)
}

// Add puts in routes that are not there yet, and returns how many were new.
func (m *Map) Add(routes []Route) (added int) {
	have := map[string]bool{}
	for _, r := range m.Routes {
		have[r.Key()] = true
	}
	for _, r := range routes {
		if !have[r.Key()] && checkPath(r.Path) == nil && method.MatchString(r.Method) {
			have[r.Key()] = true
			m.Routes = append(m.Routes, r)
			added++
		}
	}
	if added > 0 {
		slices.SortStableFunc(m.Routes, func(a, b Route) int {
			return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method))
		})
	}
	return added
}

var (
	openPaths  = regexp.MustCompile(`(?i)(^|/)(log-?in|sign-?in|sign-?up|register|log-?out|sign-?out|health(z|check)?|ping|ready|live(ness)?|status|docs|openapi[^/]*|swagger[^/]*|static|assets|public|favicon[^/]*|robots\.txt|webhooks?|callback|oauth2?|sso|csrf[^/]*|forgot[^/]*|reset[^/]*|verify[^/]*|\.well-known)(/|$)`)
	adminPaths = regexp.MustCompile(`(?i)(^|/)(admin|administrator|backoffice|staff|superuser|internal)(/|$)`)
	lastIsName = regexp.MustCompile(`\{[^{}/]*\}/?$`)
)

// guess says who most likely should use a route. The user has the last word.
func guess(r Route) string {
	has := func(c string) bool { return slices.Contains(r.Checks, c) }
	switch {
	case has(Admin) || adminPaths.MatchString(r.Path):
		return Admin
	case openPaths.MatchString(r.Path) && !parameter.MatchString(r.Path) && !has(Login) && !has(Owner):
		return Public
	case parameter.MatchString(r.Path) && (has(Owner) || lastIsName.MatchString(r.Path) && r.Method != "POST"):
		return Owner
	case has(Login):
		return Login
	}
	return Unknown
}

// complete fills in the guesses for new routes.
func complete(routes []Route) []Route {
	lists := map[string]string{} // without and with the final slash
	for _, r := range routes {
		if r.Method == "GET" && !parameter.MatchString(r.Path) {
			lists[strings.TrimSuffix(r.Path, "/")] = r.Path
		}
	}
	for i := range routes {
		r := &routes[i]
		if r.Who == "" {
			r.Who = guess(*r)
		}
		if r.Who == Owner && r.List == "" && r.Example == "" {
			up := strings.TrimSuffix(lastIsName.ReplaceAllString(r.Path, ""), "/")
			r.List = lists[up]
		}
	}
	return routes
}
