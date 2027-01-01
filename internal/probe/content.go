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
	unseen  = regexp.MustCompile(`(?is)<(script|style|template|noscript|svg)\b.*?</(script|style|template|noscript|svg)\s*>|<!--.*?-->|<[^>]*>`)
	word    = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}.,@:'-]*`)
	refused = regexp.MustCompile(`(?i)\b(forbidden|denied|not allowed|unauthori[sz]ed|not authori[sz]ed|no permission|permission|log ?in|sign ?in|password|not found)\b`)
)

// read splits an answer into words. JSON gives "name=value" for each text or number.
func read(body []byte) words {
	w := words{}
	var v any
	if json.Unmarshal(body, &v) == nil {
		fields(v, "", w)
		return w
	}
	text := html.UnescapeString(unseen.ReplaceAllString(string(body), " "))
	for _, x := range word.FindAllString(text, 50000) {
		if x = strings.TrimRight(strings.ToLower(x), ".,:'-"); len(x) > 1 {
			w[x] = true
		}
	}
	return w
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

const maxIDs = 200

// ids finds the items that a list shows, for a route with one parameter.
func ids(body []byte, r access.Route) (out []string) {
	add := func(s string) {
		if s != "" && len(s) < 200 && len(out) < maxIDs && !slices.Contains(out, s) {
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
