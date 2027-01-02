// Package attack plans harmless test requests for one input and judges the answers.
// It never opens a connection: a Send function does that, so every request still
// passes through the guard's limits. All attack strings are in payloads.go.
package attack

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// Request is one request to the app.
type Request struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    []byte
	Kind    string // content type
	Guess   bool   // the app may not have this address
	Leaves  string // what a request with changes may leave behind, for the closing note
}

// Reply is its answer.
type Reply struct {
	Status  int
	Headers map[string][]string
	Body    []byte
	Took    time.Duration
	Err     error
}

// Send makes one request. The caller (the guard) keeps the limits.
type Send func(ctx context.Context, r Request) Reply

// Callback is a listener on this computer that an app may be tricked into reaching.
type Callback interface {
	URL(id string) string
	Seen(id string) bool
}

// Spot is one input of a concrete request that attacks can change.
type Spot struct {
	Base  Request      // the normal request, with ordinary values
	In    access.Input // the input under test
	Value string       // its normal value, if known
}

// setFile is like set, but a path segment keeps its slashes, so a traversal payload
// such as ../../etc/passwd is sent whole.
func (s Spot) setFile(value string) Request {
	if s.In.Place != "path" {
		return s.set(value)
	}
	r := s.set(s.Value) // a normal request, then swap the raw segment
	clean, raw, hasQuery := strings.Cut(r.Path, "?")
	parts := strings.Split(clean, "/")
	at := len(parts) - 1
	for i, p := range parts {
		if p == s.Value && s.Value != "" {
			at = i
			break
		}
	}
	parts[at] = value
	r.Path = strings.Join(parts, "/")
	if hasQuery {
		r.Path += "?" + raw
	}
	return r
}

// set returns the normal request with this input changed to value.
func (s Spot) set(value string) Request {
	r := s.Base
	r.Headers = map[string]string{}
	for k, v := range s.Base.Headers {
		r.Headers[k] = v
	}
	switch s.In.Place {
	case "query":
		path, raw, _ := strings.Cut(r.Path, "?")
		q, _ := url.ParseQuery(raw)
		q.Set(s.In.Name, value)
		r.Path = path + "?" + q.Encode()
	case "path":
		r.Path = replaceSegment(r.Path, s.Value, value)
	case "header":
		r.Headers[s.In.Name] = value
	case "cookie":
		r.Headers["Cookie"] = setCookie(r.Headers["Cookie"], s.In.Name, value)
	case "form":
		v := parseForm(r.Body)
		v.Set(s.In.Name, value)
		r.Body, r.Kind = []byte(v.Encode()), "application/x-www-form-urlencoded"
	case "json":
		r.Body = setJSON(r.Body, s.In.Name, value)
		r.Kind = "application/json"
	}
	return r
}

// replaceSegment puts value where the old path value sat, by exact segment.
func replaceSegment(path, old, value string) string {
	clean, raw, hasQuery := strings.Cut(path, "?")
	parts := strings.Split(clean, "/")
	done := false
	for i, p := range parts {
		if p == old && old != "" {
			parts[i] = url.PathEscape(value)
			done = true
			break
		}
	}
	if !done && len(parts) > 0 { // no known value: change the last segment
		parts[len(parts)-1] = url.PathEscape(value)
	}
	clean = strings.Join(parts, "/")
	if hasQuery {
		return clean + "?" + raw
	}
	return clean
}

func parseForm(body []byte) url.Values {
	v, _ := url.ParseQuery(string(body))
	if v == nil {
		v = url.Values{}
	}
	return v
}

func setCookie(have, name, value string) string {
	var out []string
	for _, c := range strings.Split(have, ";") {
		if n, _, ok := strings.Cut(strings.TrimSpace(c), "="); ok && n != name && n != "" {
			out = append(out, strings.TrimSpace(c))
		}
	}
	out = append(out, name+"="+value)
	return strings.Join(out, "; ")
}

func setJSON(body []byte, name, value string) []byte {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || m == nil {
		m = map[string]any{}
	}
	m[name] = value
	b, _ := json.Marshal(m)
	return b
}

// A probe tries one class on one spot. It returns a finding, or nil if it does not apply.
type probe func(ctx context.Context, send Send, s Spot, cb Callback) *model.Finding

// watch passes requests on. ended says why the run ended, if it did: then the last tests
// have no result, and the rest are not done.
func watch(send Send) (watched Send, ended func() string) {
	why := ""
	return func(ctx context.Context, r Request) Reply {
		reply := send(ctx, r)
		if ctx.Err() != nil {
			why = interrupted
		} else if errors.Is(reply.Err, guard.ErrStopped) {
			why = stopped
		}
		return reply
	}, func() string { return why }
}

const (
	interrupted = "the run was interrupted before this was finished"
	stopped     = "the run was stopped before this was finished"
)

// Ended is the reason for a route or a group of tests that was not finished, or not even
// begun, because the user interrupted the run or the sender stopped it.
func Ended(ctx context.Context) string {
	if ctx.Err() != nil {
		return interrupted
	}
	return stopped
}

// Run tries every probe on one spot. notTested names classes skipped here, with a reason.
func Run(ctx context.Context, send Send, s Spot, cb Callback) (found []model.Finding, notTested map[string]string) {
	notTested = map[string]string{}
	if s.Value != "" && s.In.Place != "path" && len(s.Base.Body) == 0 {
		s.Base = s.set(s.Value) // the path may come without its example
	}
	at := model.Location{File: s.Base.Method + " " + access.WithoutQuery(s.Base.Path)}
	var leaks func() *model.Finding
	send, leaks = watchErrors(send, s)
	defer func() {
		if f := leaks(); f != nil {
			f.Location = at
			found = append(found, *f)
		}
	}()
	for _, p := range probes {
		if ctx.Err() != nil {
			return found, notTested
		}
		if f := p(ctx, send, s, cb); f != nil {
			if f.Class == skipClass {
				notTested[f.ID] = f.Why
				continue
			}
			f.Location = at
			found = append(found, *f)
		}
	}
	return found, notTested
}

const skipClass = "skip"

func skip(id, why string) *model.Finding { return &model.Finding{Class: skipClass, ID: id, Why: why} }

var probes = []probe{sqlInjection, commandInjection, templateInjection, reflectedXSS, pathTraversal, serverSideRequest, headerInjection, openRedirect}

// headerInjection (B10) cannot be sent through the standard HTTP client, which rejects
// line breaks in header values, and query or body placements percent-encode them. So it
// is reported as not tested rather than claimed.
func headerInjection(ctx context.Context, send Send, s Spot, _ Callback) *model.Finding {
	return skip("B10", "header injection: the standard HTTP client will not send the line break this test needs")
}

// hget returns a response header, matching the name without regard to case.
func hget(h map[string][]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// hall returns every value of a response header, joined.
func hall(h map[string][]string, key string) string {
	var all []string
	for k, v := range h {
		if strings.EqualFold(k, key) {
			all = append(all, v...)
		}
	}
	return strings.Join(all, ", ")
}

// bodyText returns the answer's body as a string, for matching.
func bodyText(r Reply) string { return string(r.Body) }

// differs reports whether two answers are materially different.
func differs(a, b Reply) bool {
	if a.Err != nil || b.Err != nil {
		return (a.Err == nil) != (b.Err == nil)
	}
	if a.Status != b.Status {
		return true
	}
	la, lb := len(a.Body), len(b.Body)
	big, small := max(la, lb), min(la, lb)
	return big-small > 16 && (small == 0 || float64(big-small)/float64(big) > 0.15)
}

// appears reports whether want is in the body but was not put there by the attack.
func appears(r Reply, want, sent string) bool {
	return !strings.Contains(sent, want) && strings.Contains(bodyText(r), want)
}

var paramLooksURL = regexp.MustCompile(`(?i)\b(url|uri|link|dest|redirect|redir|next|return|callback|continue|target|to|site|domain|host|feed|image|img|path|file|load|fetch|proxy|webhook)\b`)

func nameLooksURL(in access.Input) bool { return paramLooksURL.MatchString(in.Name) }

func finding(class, id, title string, conf model.Confidence, sev model.Level, evidence, why, fix string) *model.Finding {
	return &model.Finding{Class: class, ID: id, Title: title, Confidence: conf, Severity: sev,
		Evidence: evidence, Why: why, Fix: fix, Producer: "attack"}
}

// delayed reports whether a value that asks for a 3-second delay makes the app wait that
// much longer than normal, twice. The extra time must be on top of the app's normal
// time, so a slow app is not mistaken for a time-based injection.
func delayed(ctx context.Context, send Send, s Spot, payload func(sec int) string, normal time.Duration) bool {
	const extra = 2500 * time.Millisecond
	for range 2 {
		slow := send(ctx, s.set(payload(3)))
		if slow.Err != nil || slow.Took < normal+extra {
			return false
		}
	}
	return true
}

// normalTime measures the app's normal answer time, taking the slowest of a few tries
// so that one quick answer does not make a slow app look fast.
func normalTime(ctx context.Context, send Send, s Spot) time.Duration {
	var most time.Duration
	for range 3 {
		if d := send(ctx, s.Base).Took; d > most {
			most = d
		}
	}
	return most
}

// parseQuery is url.ParseQuery, for tests in this package.
func parseQuery(raw string) (url.Values, error) { return url.ParseQuery(raw) }
