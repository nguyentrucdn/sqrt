// Package access lists an app's routes and who should be able to use each one.
package access

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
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
	// Result says how to see whether a change took effect (A5, H3). Webhook is the
	// forged request of H3. Both are used only with --allow-changes.
	Result  *Check   `json:"result,omitempty"`
	Webhook *Webhook `json:"webhook,omitempty"`
	// Inputs the app reads. place is query, path, header, cookie, form or json.
	Inputs []Input `json:"inputs,omitempty"`
	// ReadsOnly allows a form or JSON body to be tested: the route does not change data.
	ReadsOnly bool     `json:"reads_only,omitempty"`
	Checks    []string `json:"checks_found,omitempty"`
	File      string   `json:"file,omitempty"`
	Line      int      `json:"line,omitempty"`
	FoundBy   string   `json:"found_by,omitempty"`
}

// A Check is how to see whether a change happened: read Path, then look for Field or
// Text. Becomes goes with Field: the text, number, true or false that it holds once the
// change happened. Allowed goes with Text: how many more times it may appear before that
// counts (default 0).
type Check struct {
	Path    string          `json:"path"`
	Field   string          `json:"field,omitempty"`
	Becomes json.RawMessage `json:"becomes,omitempty"`
	Text    string          `json:"text,omitempty"`
	Allowed int             `json:"allowed,omitempty"`
}

// A Step is one request of a flow.
type Step struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// A Flow is an ordered sequence of steps and a Result that shows its outcome (A10).
type Flow struct {
	Name   string `json:"name"`
	Steps  []Step `json:"steps"`
	Result Check  `json:"result"`
}

// A Webhook is a request the app is meant to accept only with a valid signature (H3).
type Webhook struct {
	Path            string          `json:"path"`
	Body            json.RawMessage `json:"body,omitempty"`
	SignatureHeader string          `json:"signature_header,omitempty"`
}

// An Input is one thing the app reads from a request.
type Input struct {
	Name    string `json:"name"`
	Place   string `json:"place"` // query, path, header, cookie, form or json
	Example string `json:"example,omitempty"`
}

// inPlaces lists where an input may sit.
var inPlaces = []string{"query", "path", "header", "cookie", "form", "json"}

// readPlaces are the ones a read-only run may use without a body.
var readPlaces = map[string]bool{"query": true, "path": true, "header": true, "cookie": true}

// allInputs lists the inputs written in the map plus those read from the path and the example.
func (r Route) allInputs() []Input {
	seen := map[string]bool{}
	var out []Input
	add := func(in Input) {
		key := in.Place + " " + in.Name
		if !seen[key] {
			seen[key] = true
			out = append(out, in)
		}
	}
	for _, in := range r.Inputs {
		add(in)
	}
	for _, m := range parameter.FindAllStringSubmatch(r.Path, -1) {
		add(Input{Name: strings.Trim(m[0], "{}"), Place: "path"})
	}
	if _, q, ok := strings.Cut(r.Example, "?"); ok {
		if vals, err := url.ParseQuery(q); err == nil {
			for name, v := range vals {
				add(Input{Name: name, Place: "query", Example: v[0]})
			}
		}
	}
	return out
}

// readInputs lists the inputs a read-only run may test. A form or JSON body is
// included only when the route is marked reads_only.
func (r Route) readInputs() []Input {
	var out []Input
	for _, in := range r.allInputs() {
		if readPlaces[in.Place] || r.ReadsOnly {
			out = append(out, in)
		}
	}
	return out
}

// Concrete returns a path that can be requested and the value of each path input.
// ok is false when the path has parameters but no example to fill them.
func (r Route) Concrete() (path string, values map[string]string, ok bool) {
	values = map[string]string{}
	if !parameter.MatchString(r.Path) {
		return r.Path, values, true
	}
	if r.Example == "" { // the examples of its inputs will do
		full := true
		path = parameter.ReplaceAllStringFunc(r.Path, func(p string) string {
			name := strings.Trim(p, "{}")
			at := slices.IndexFunc(r.Inputs, func(in Input) bool { return in.Place == "path" && in.Name == name && in.Example != "" })
			if at < 0 {
				full = false
				return p
			}
			values[name] = r.Inputs[at].Example
			return url.PathEscape(values[name])
		})
		if !full || checkRealPath(path) != nil {
			return "", nil, false
		}
		return path, values, true
	}
	tmpl := strings.Split(r.Path, "/")
	exClean, _, _ := strings.Cut(r.Example, "?")
	ex := strings.Split(exClean, "/")
	if len(tmpl) != len(ex) {
		return r.Example, values, true // shapes differ; still usable, names unknown
	}
	for i, seg := range tmpl {
		if m := parameter.FindStringSubmatch(seg); m != nil && seg == m[0] {
			if v, err := url.PathUnescape(ex[i]); err == nil {
				values[strings.Trim(seg, "{}")] = v
			}
		}
	}
	return r.Example, values, true
}

// ReadInputsExported lists the inputs a read-only run may test.
func (r Route) ReadInputs() []Input { return r.readInputs() }

// Name is how reports show a route and how --only selects it. It leaves out any query,
// which may hold private values.
func (r Route) Name() string { return r.Method + " " + WithoutQuery(r.Path) }

// WithoutQuery cuts a path before its question mark.
func WithoutQuery(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return path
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

var (
	inputTag = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	isHidden = regexp.MustCompile(`(?i)\btype\s*=\s*["']?hidden`)
	nameOf   = regexp.MustCompile(`(?i)\bname\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	// Some frameworks let these fields turn a POST into another method, such as DELETE.
	override  = regexp.MustCompile(`(?i)(^|[^a-z])_+method([^a-z]|$)|http[-_]?method|method[-_]?override|override[-_]?method`)
	anyMethod = regexp.MustCompile(`(?i)method`)
	verb      = regexp.MustCompile(`(?i)^\s*(get|head|post|put|patch|delete|options|trace|connect)\s*$`)
	valueOf   = regexp.MustCompile(`(?i)\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

func attribute(re *regexp.Regexp, tag string) string {
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1] + m[2])
}

// Body fills in a login request, and returns it with its content type. page is the login
// page, for a form: it often holds hidden values that must be sent back.
func (l LoginSteps) Body(page []byte, user, password string) (body []byte, kind string) {
	fill := strings.NewReplacer("{user}", user, "{password}", password)
	if l.Format != "form" {
		v := map[string]string{}
		for k, x := range l.Fields {
			v[k] = fill.Replace(x)
		}
		body, _ = json.Marshal(v)
		return body, "application/json"
	}
	v := url.Values{}
	for _, tag := range inputTag.FindAllString(string(page), 100) {
		n, x := attribute(nameOf, tag), attribute(valueOf, tag)
		if n == "" || !isHidden.MatchString(tag) || override.MatchString(n) || anyMethod.MatchString(n) && verb.MatchString(x) {
			continue
		}
		v.Set(n, x)
	}
	for k, x := range l.Fields {
		v.Set(k, fill.Replace(x))
	}
	return []byte(v.Encode()), "application/x-www-form-urlencoded"
}

// Map is what the user checks and corrects.
type Map struct {
	Help      []string    `json:"help"`
	Confirmed bool        `json:"confirmed"`
	Login     *LoginSteps `json:"login,omitempty"`
	Routes    []Route     `json:"routes"`
	Flows     []Flow      `json:"flows,omitempty"` // ordered steps for A10
}

var help = []string{
	"This lists what your app answers to, and a guess of who may use it. Please correct it.",
	"who: public, login (any logged-in user), owner (only the user it belongs to), admin, or unknown (not tested).",
	"For owner, set list to a page where users see their own items, or example to the full path of one item of user A.",
	"Add routes that are missing. Then set confirmed to true, so that proven leaks are reported as CONFIRMED.",
	"Optional login: {\"path\": \"/login\", \"format\": \"json\", \"fields\": {\"email\": \"{user}\", \"password\": \"{password}\"}, \"token\": \"name of the token in the answer, if any\"}.",
	"Optional inputs: [{\"name\": \"q\", \"place\": \"query\"}]. place is query, path, header, cookie, form or json. reads_only: true lets a form or JSON body be tested on a route that does not change data.",
	"For sqrt test --allow-changes, set result on a route: {\"path\": \"/page\", \"field\": \"role\"}, or text instead of field. It names a page of user A that shows whether the change happened. The changes stay, so use a test database.",
	"With field, also set becomes to the value it holds once the change happened: {\"path\": \"/order\", \"field\": \"status\", \"becomes\": \"paid\"}. Without it, a skipped step or a forged webhook is at most LIKELY, because the field may have changed to \"rejected\".",
	"Reset the test data before each run. A second run without a reset cannot judge these tests, because the page may already show the change.",
	"Extra fields: give the route a body and a result whose field is role, isAdmin, is_admin or admin. sqrt sends the request twice: first as it is, then with that field added. User A may gain those rights.",
	"Forged webhooks: set webhook: {\"path\": \"/hook\", \"body\": {}, \"signature_header\": \"X-Signature\"} and result on a route.",
	"Skipped steps: flows: [{\"name\": \"checkout\", \"steps\": [{\"method\": \"POST\", \"path\": \"/cart\"}, {\"method\": \"POST\", \"path\": \"/pay\"}], \"result\": {...}}]. List at least two steps. sqrt sends only the last one, and it is really sent, also if it is a payment. The flow must start from a clean state: none of its steps done yet for user A, so reset the test data before each run.",
	"Never write passwords or tokens in this file.",
}

var (
	parameter = regexp.MustCompile(`\{[^{}/]*\}`)
	method    = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE)$`)
	goodPath  = regexp.MustCompile(`^/[^\s\\#]*$`)
)

var errDeletes = errors.New("it asks the app to delete something, and nothing is ever deleted")

// deletes reports a field that can turn a POST into a DELETE in some frameworks.
func deletes(name, value string) bool {
	return anyMethod.MatchString(name) && strings.EqualFold(strings.TrimSpace(value), "delete")
}

// checkBody refuses a JSON body with such a field anywhere.
func checkBody(body json.RawMessage) error {
	var v any
	if len(body) == 0 || json.Unmarshal(body, &v) != nil {
		return nil
	}
	var found func(any) bool
	found = func(v any) bool {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && deletes(k, s) || found(x) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(v, found)
		}
		return false
	}
	if found(v) {
		return errDeletes
	}
	return nil
}

func checkPath(p string) error {
	if !goodPath.MatchString(p) || strings.HasPrefix(p, "//") || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return fmt.Errorf("%q is not a path such as /orders/{id}", p)
	}
	_, query, _ := strings.Cut(p, "?")
	values, _ := url.ParseQuery(query) // what it could read is enough
	for k, all := range values {
		if slices.ContainsFunc(all, func(v string) bool { return deletes(k, v) }) {
			return errDeletes
		}
	}
	return nil
}

// checkRealPath is checkPath for a path that is sent as it is written.
func checkRealPath(p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	if parameter.MatchString(p) {
		return fmt.Errorf("%q must be a real path, without {names}", p)
	}
	return nil
}

var (
	headerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	// These steer the connection or the body, and never carry a signature.
	reserved = regexp.MustCompile(`(?i)^(host|connection|content-length|content-type|transfer-encoding)$`)
)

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
		for k, v := range l.Fields {
			if deletes(k, v) {
				return fmt.Errorf("login: %w", errDeletes)
			}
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
		for _, in := range r.Inputs {
			if in.Name == "" || strings.ContainsFunc(in.Name, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
				return fmt.Errorf("%s %s: an input needs a name without spaces", r.Method, r.Path)
			}
			if !slices.Contains(inPlaces, in.Place) {
				return fmt.Errorf("%s %s: input %q has place %q, not one of %s", r.Method, r.Path, in.Name, in.Place, strings.Join(inPlaces, ", "))
			}
		}
		where := r.Method + " " + r.Path
		if err := checkBody(r.Body); err != nil {
			return fmt.Errorf("%s: body: %w", where, err)
		}
		if r.Result != nil {
			if err := checkResult(*r.Result, where); err != nil {
				return err
			}
		}
		if r.Webhook != nil {
			if err := checkRealPath(r.Webhook.Path); err != nil {
				return fmt.Errorf("%s: webhook %w", where, err)
			}
			if err := checkBody(r.Webhook.Body); err != nil {
				return fmt.Errorf("%s: webhook body: %w", where, err)
			}
			if h := r.Webhook.SignatureHeader; h != "" && (!headerName.MatchString(h) || reserved.MatchString(h)) {
				return fmt.Errorf("%s: webhook signature_header must be the name of an ordinary header, such as X-Signature", where)
			}
		}
	}
	for _, f := range m.Flows {
		if f.Name == "" {
			return errors.New("a flow needs a name")
		}
		if len(f.Steps) < 2 {
			return fmt.Errorf("flow %q: needs at least two steps, so that one can be skipped", f.Name)
		}
		for _, s := range f.Steps {
			if !method.MatchString(s.Method) {
				return fmt.Errorf("flow %q: unknown method %q", f.Name, s.Method)
			}
			if s.Method == "DELETE" {
				return fmt.Errorf("flow %q: DELETE is never sent", f.Name)
			}
			if err := checkRealPath(s.Path); err != nil {
				return fmt.Errorf("flow %q: %w", f.Name, err)
			}
			if err := checkBody(s.Body); err != nil {
				return fmt.Errorf("flow %q: body: %w", f.Name, err)
			}
		}
		if err := checkResult(f.Result, "flow "+f.Name); err != nil {
			return err
		}
	}
	return nil
}

// checkResult rejects a Check that cannot be read or that names nothing to look for.
func checkResult(c Check, where string) error {
	if err := checkRealPath(c.Path); err != nil {
		return fmt.Errorf("%s: result %w", where, err)
	}
	if c.Field == "" && c.Text == "" {
		return fmt.Errorf("%s: result needs a field or text to look for", where)
	}
	if c.Allowed < 0 {
		return fmt.Errorf("%s: result allowed cannot be negative", where)
	}
	if c.Field != "" && c.Allowed != 0 {
		return fmt.Errorf("%s: result allowed counts how often a text appears, so use it with text, not with field", where)
	}
	if len(c.Becomes) == 0 {
		return nil
	}
	if c.Field == "" {
		return fmt.Errorf("%s: result becomes is the new value of a field, so use it with field, not with text", where)
	}
	var v any
	if err := json.Unmarshal(c.Becomes, &v); err != nil {
		return fmt.Errorf("%s: result becomes: %w", where, err)
	}
	switch v := v.(type) {
	case bool, float64:
		return nil
	case string:
		if strings.TrimSpace(v) != "" {
			return nil
		}
	}
	return fmt.Errorf("%s: result becomes must be a text, a number, true or false", where)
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
	have := map[string]int{} // where it is, counted from 1
	for i, r := range m.Routes {
		have[r.Key()] = i + 1
	}
	for _, r := range routes {
		if at := have[r.Key()]; at > 0 {
			if old := &m.Routes[at-1]; len(old.Inputs) == 0 {
				old.Inputs = r.Inputs
			}
		} else if checkPath(r.Path) == nil && method.MatchString(r.Method) {
			m.Routes = append(m.Routes, r)
			have[r.Key()] = len(m.Routes)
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
