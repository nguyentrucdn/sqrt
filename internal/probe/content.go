package probe

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/access"
)

// words is what an answer says, without its form.
type words map[string]bool

var (
	word    = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}.,@:'-]*`)
	refusal = regexp.MustCompile(`(?i)\b(forbidden|denied|not allowed|unauthori[sz]ed|not authori[sz]ed|permissions?|no access|not have access|cannot (see|access|view|open)|can't (see|access|view|open)|log ?in|sign ?in|password|not found|not yours)\b`)
	lastTag = regexp.MustCompile(`(?i)^</?([a-z]+)`)
)

// read splits an answer into words. JSON gives "name=value" for each text or number.
func read(body []byte) words {
	w := words{}
	var v any
	if json.Unmarshal(body, &v) == nil {
		fields(v, "", w)
		return w
	}
	text := html.UnescapeString(visible(string(body)))
	for _, x := range word.FindAllString(text, 50000) {
		if x = strings.TrimRight(strings.ToLower(x), ".,:'-"); len(x) > 1 {
			w[x] = true
		}
	}
	return w
}

// visible removes tags, and everything inside scripts and styles, in one pass.
func visible(s string) string {
	var b strings.Builder
	for s != "" {
		at := strings.IndexByte(s, '<')
		if at < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:at])
		b.WriteByte(' ')
		s = s[at:]
		if strings.HasPrefix(s, "<!--") {
			if _, rest, ok := strings.Cut(s, "-->"); ok {
				s = rest
				continue
			}
			break
		}
		name := lastTag.FindStringSubmatch(s[:min(len(s), 20)])
		end := strings.IndexByte(s, '>')
		if name == nil || end < 0 {
			if end < 0 {
				break
			}
			s = s[1:]
			continue
		}
		open := s[1] != '/'
		s = s[end+1:]
		if n := strings.ToLower(name[1]); open && slices.Contains([]string{"script", "style", "template", "noscript", "svg"}, n) {
			at := indexFold(s, "</"+n)
			if at < 0 {
				break // the rest of the page is inside it
			}
			s = s[at:]
		}
	}
	return b.String()
}

// indexFold finds lower-case text in s, whatever the case in s.
func indexFold(s, want string) int {
	for from := 0; ; {
		at := strings.IndexByte(s[from:], '<')
		if at < 0 {
			return -1
		}
		at += from
		if len(s)-at >= len(want) && strings.EqualFold(s[at:at+len(want)], want) {
			return at
		}
		from = at + 1
	}
}

// own returns the fields of the object that has the given ID, or nil if there is none.
// What stands around it, such as the viewer's own profile, says nothing about a leak.
func own(body []byte, id string) words {
	if id == "" {
		return nil
	}
	var v any
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return nil
	}
	var find func(v any, depth int) map[string]any
	find = func(v any, depth int) map[string]any {
		if depth > 8 {
			return nil
		}
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if l := strings.ToLower(k); (strings.HasSuffix(l, "id") || l == "slug" || l == "number" || l == "key" || l == "code") && fmt.Sprint(x) == id {
					return v
				}
			}
			for _, x := range v {
				if o := find(x, depth+1); o != nil {
					return o
				}
			}
		case []any:
			for _, x := range v {
				if o := find(x, depth+1); o != nil {
					return o
				}
			}
		}
		return nil
	}
	o := find(v, 0)
	if o == nil {
		return nil
	}
	b, _ := json.Marshal(o)
	return read(b).drop(id)
}

func fields(v any, name string, w words) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			fields(x, k, w)
		}
	case []any:
		for _, x := range v {
			fields(x, name, w)
		}
	case string, float64:
		if s := fmt.Sprint(v); s != "" {
			w[name+"="+s] = true
		}
	}
}

// without returns the words of w that are in none of the others.
func (w words) without(others ...words) words {
	out := words{}
	for x := range w {
		if !slices.ContainsFunc(others, func(o words) bool { return o[x] }) {
			out[x] = true
		}
	}
	return out
}

func (w words) both(o words) words {
	out := words{}
	for x := range w {
		if o[x] {
			out[x] = true
		}
	}
	return out
}

// drop removes words that only repeat the ID that was asked for.
func (w words) drop(id string) words {
	for x := range w {
		_, value, isField := strings.Cut(x, "=")
		if strings.EqualFold(x, id) || isField && value == id {
			delete(w, x)
		}
	}
	return w
}

// share says how much of w is in o, from 0 to 1.
func (w words) share(o words) float64 {
	if len(w) == 0 {
		return 0
	}
	return float64(len(w.both(o))) / float64(len(w))
}

var (
	parameter = regexp.MustCompile(`\{([^{}/]*)\}`)
	digits    = regexp.MustCompile(`^\d+$`)
	uuid      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex24     = regexp.MustCompile(`(?i)^[0-9a-f]{24}$`)
)

// missing returns an ID of the same kind that should not exist.
func missing(id string) string {
	switch {
	case digits.MatchString(id):
		return "999999937"
	case uuid.MatchString(id):
		return "5b7c9a10-3e2d-4f61-8a94-0d1e2f3a4b5c"
	case hex24.MatchString(id):
		return "5b7c9a103e2d4f618a940d1e"
	}
	return "sqrt-no-such-item"
}

// ids finds the items that a list shows, for a route with one parameter.
func ids(body []byte, r access.Route) (out []string) {
	have := map[string]bool{}
	add := func(s string) {
		if s != "" && len(s) < 200 && !have[s] {
			have[s] = true
			out = append(out, s)
		}
	}
	at := parameter.FindStringSubmatchIndex(r.Path)
	if at == nil {
		return nil
	}
	name := r.Path[at[2]:at[3]]
	var v any
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber() // large numbers keep all digits
	if d.Decode(&v) == nil {
		names := []string{name, strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(name, "Id"), "_id"), "_") + "Id", "id", "_id", "uuid", "guid", "slug", "number", "key"}
		if name == "pk" {
			names = append([]string{"id"}, names...)
		}
		items(v, 0, func(o map[string]any) {
			for _, n := range names {
				switch x := o[n].(type) {
				case string:
					add(x)
				case json.Number:
					add(x.String())
				default:
					continue
				}
				return
			}
		})
		return out
	}
	link := regexp.MustCompile(regexp.QuoteMeta(r.Path[:at[0]]) + `([^/"'?#<>\s&]+)` + regexp.QuoteMeta(r.Path[at[1]:]) + `["'?#\s<&]`)
	for _, m := range link.FindAllStringSubmatch(string(body), -1) {
		if s := html.UnescapeString(m[1]); !slices.Contains([]string{"new", "create", "edit", "search", "export"}, s) {
			add(s)
		}
	}
	return out
}

// items calls f for every object in a list.
func items(v any, depth int, f func(map[string]any)) {
	if depth > 5 {
		return
	}
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			if o, ok := x.(map[string]any); ok {
				if inner, ok := o["node"].(map[string]any); ok {
					o = inner
				}
				f(o)
			}
		}
	case map[string]any:
		for _, x := range v {
			items(x, depth+1, f)
		}
	}
}
