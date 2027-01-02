package attack

import (
	"encoding/json"
	"strings"

	"sqrt/internal/access"
)

// The change tests (A5, A10, H3) each send one request that can alter data, only with
// --allow-changes. A 200 answer never counts: each reads a result page before and after
// and calls the change CONFIRMED only when that page actually moved. All the data these
// tests send lives here and in payloads.go.

// changed reports whether the result page moved between before and after, by more than
// the map allows. With a field, it looks at that JSON field's value; with text, it
// counts how many more times the text appears.
func changed(before, after Reply, c access.Check) bool {
	switch {
	case c.Field != "":
		return jsonField(after.Body, c.Field) != jsonField(before.Body, c.Field)
	case c.Text != "":
		return countText(after.Body, c.Text)-countText(before.Body, c.Text) > c.Allowed
	}
	return false
}

// jsonField returns the first value of a field anywhere in a JSON body, as text, so
// strings, numbers and booleans can be compared. It returns "" when the field is absent,
// so a field that appears for the first time reads as a change.
func jsonField(body []byte, field string) string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	return lookupField(v, field)
}

func lookupField(v any, field string) string {
	switch v := v.(type) {
	case map[string]any:
		if x, ok := v[field]; ok {
			return valueText(x)
		}
		for _, x := range v {
			if s := lookupField(x, field); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range v {
			if s := lookupField(x, field); s != "" {
				return s
			}
		}
	}
	return ""
}

func valueText(x any) string {
	b, _ := json.Marshal(x)
	return string(b)
}

func countText(body []byte, text string) int {
	return strings.Count(string(body), text)
}
