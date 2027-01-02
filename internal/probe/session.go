package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/access"
	"sqrt/internal/guard"
)

// Account is a test user. Use a token, a cookie, or a name and password.
type Account struct{ User, Password, Token, Cookie string }

func (a Account) empty() bool { return a == Account{} }

type session struct {
	who        string // A, B, admin or nobody
	cookies    map[string]string
	setCookies []string // raw Set-Cookie lines from login, for flag checks
	token      string
	page       string // a page that answers this user, but not strangers
	proven     bool   // page was looked for
}

const maxBody = 5 << 20

// authHeaders returns the Authorization and Cookie headers for this session.
func (s *session) authHeaders() map[string]string {
	h := map[string]string{}
	if s.token != "" {
		h["Authorization"] = s.token
	}
	var cookies []string
	for _, n := range slices.Sorted(maps.Keys(s.cookies)) {
		cookies = append(cookies, n+"="+s.cookies[n])
	}
	if len(cookies) > 0 {
		h["Cookie"] = strings.Join(cookies, "; ")
	}
	return h
}

// Login logs in an account and returns the headers that mark a request as that user,
// for other packages that send their own requests through the same client.
func Login(ctx context.Context, c *guard.AppClient, a Account, l *access.LoginSteps) (map[string]string, error) {
	h, _, err := LoginDetail(ctx, c, a, l)
	return h, err
}

// LoginDetail logs in and also returns the raw Set-Cookie lines from the login answer,
// so cookie flags can be checked.
func LoginDetail(ctx context.Context, c *guard.AppClient, a Account, l *access.LoginSteps) (map[string]string, []string, error) {
	if a.empty() {
		return map[string]string{}, nil, nil
	}
	t := &test{client: c, log: func(string) {}}
	s, err := t.login(ctx, "A", a, l)
	if err != nil {
		return nil, nil, err
	}
	return s.authHeaders(), s.setCookies, nil
}

// send makes a request that the plan allows and writes it to the log. The client
// keeps the limits on speed and number.
func (t *test) send(ctx context.Context, s *session, method, path, kind string, body []byte) (guard.AppReply, error) {
	h := s.authHeaders()
	h["Accept"] = "application/json, text/html;q=0.9, */*;q=0.5"
	if kind != "" {
		h["Content-Type"] = kind
	}
	r, err := t.client.Send(ctx, method, path, h, body, maxBody)
	if ctx.Err() != nil {
		err = errors.New("stopped")
	}
	if errors.Is(err, guard.ErrStopped) { // it was never sent
		return r, err
	}
	t.sent++
	if err != nil {
		t.log(fmt.Sprintf("%-6s %s %s: no answer", s.who, method, path))
		return r, err
	}
	t.log(fmt.Sprintf("%-6s %s %s: %d", s.who, method, path, r.Status))
	for _, c := range r.Headers["Set-Cookie"] {
		s.setCookies = append(s.setCookies, c)
		pair, _, _ := strings.Cut(c, ";")
		if n, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && s.who != nobody {
			s.cookies[n] = v
		}
	}
	return r, nil
}

var (
	inputTag = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	isHidden = regexp.MustCompile(`(?i)\btype\s*=\s*["']?hidden`)
	nameOf   = regexp.MustCompile(`(?i)\bname\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	valueOf  = regexp.MustCompile(`(?i)\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

func attribute(re *regexp.Regexp, tag string) string {
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1] + m[2])
}

// login returns a session for a test user.
func (t *test) login(ctx context.Context, who string, a Account, l *access.LoginSteps) (*session, error) {
	s := &session{who: who, cookies: map[string]string{}}
	for c := range strings.SplitSeq(a.Cookie, ";") { // the app may replace these later
		if n, v, ok := strings.Cut(strings.TrimSpace(c), "="); ok {
			s.cookies[n] = v
		}
	}
	if a.Token != "" {
		if s.token = a.Token; !strings.Contains(a.Token, " ") {
			s.token = "Bearer " + a.Token
		}
	}
	if a.Token != "" || a.Cookie != "" {
		if strings.ContainsAny(a.Token+a.Cookie, "\r\n") {
			return nil, fmt.Errorf("the token or cookie of user %s has more than one line", who)
		}
		return s, nil
	}
	if l == nil {
		return nil, fmt.Errorf("to log in with a name and password, add login to %s, or use a token or cookie", access.FileName)
	}
	fill := strings.NewReplacer("{user}", a.User, "{password}", a.Password)
	var body []byte
	kind := "application/json"
	if l.Format == "json" {
		v := map[string]string{}
		for k, x := range l.Fields {
			v[k] = fill.Replace(x)
		}
		body, _ = json.Marshal(v)
	} else {
		kind = "application/x-www-form-urlencoded"
		v := url.Values{}
		// Login pages often hold a hidden value that must be sent back.
		page, err := t.send(ctx, s, "GET", l.Path, "", nil)
		if err != nil {
			return nil, err
		}
		for _, tag := range inputTag.FindAllString(string(page.Body), 100) {
			if n := attribute(nameOf, tag); n != "" && isHidden.MatchString(tag) {
				v.Set(n, attribute(valueOf, tag))
			}
		}
		for k, x := range l.Fields {
			v.Set(k, fill.Replace(x))
		}
		body = []byte(v.Encode())
	}
	r, err := t.send(ctx, s, "POST", l.Path, kind, body)
	if err != nil {
		return nil, err
	}
	if r.Status >= 400 {
		return nil, fmt.Errorf("user %s could not log in: status %d", who, r.Status)
	}
	if l.Token != "" {
		var v any
		token := ""
		if json.Unmarshal(r.Body, &v) == nil {
			token = lookup(v, l.Token)
		}
		if token == "" {
			return nil, fmt.Errorf("user %s: the login answer has no %q", who, l.Token)
		}
		s.token = "Bearer " + token
	} else if len(s.cookies) == 0 {
		return nil, fmt.Errorf("user %s could not log in: the app gave no session cookie", who)
	}
	return s, nil
}

func lookup(v any, name string) string {
	switch v := v.(type) {
	case map[string]any:
		if s, ok := v[name].(string); ok {
			return s
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if s := lookup(v[k], name); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range v {
			if s := lookup(x, name); s != "" {
				return s
			}
		}
	}
	return ""
}
