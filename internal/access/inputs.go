package access

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var (
	// Changing these breaks the connection or the login, so they say nothing about the route.
	plainHeader = regexp.MustCompile(`(?i)^(authorization|cookie|host|connection|content-.*|transfer-encoding|accept.*|origin|upgrade|expect|range|if-.*|.*(token|csrf|xsrf|api-?key|signature).*)$`)
	loginCookie = regexp.MustCompile(`(?i)token|sess|sid$|csrf|xsrf|auth|jwt`)
	inputName   = regexp.MustCompile(`^[\w.$\[\]-]{1,80}$`)
	listedName  = regexp.MustCompile(`^\s*['"]?([\w$-]+)`)
)

// useful drops inputs that should not be tested, and doubles.
func useful(path string, all []Input) (out []Input) {
	seen := map[string]bool{}
	for _, m := range parameter.FindAllString(path, -1) {
		seen["code "+strings.Trim(m, "{}")] = true
	}
	for _, in := range all {
		key := in.Place + " " + in.Name
		switch {
		case !inputName.MatchString(in.Name) || !slices.Contains(inPlaces, in.Place) || seen[key],
			in.Place == "header" && plainHeader.MatchString(in.Name), in.Place == "cookie" && loginCookie.MatchString(in.Name),
			in.Place != "path" && seen["code "+in.Name]: // the path holds it
			continue
		}
		seen[key] = true
		out = append(out, in)
	}
	return out
}

// inputsIn finds what the code of a route reads from a request. In a pattern, name is one
// input and names a list of them. The place "any" means the query of a GET, and otherwise a form.
func (f framework) inputsIn(method, path, code string) []Input {
	var all []Input
	get := method == "GET" || method == "HEAD"
	for _, place := range slices.Sorted(maps.Keys(f.Inputs)) {
		if get && (place == "json" || place == "form") {
			continue // a GET has no body
		}
		in := place
		if place == "any" {
			if in = "form"; get {
				in = "query"
			}
		}
		for _, p := range f.Inputs[place] {
			for _, m := range p.FindAllStringSubmatch(code, 100) {
				g := p.groups(m)
				if g["name"] != "" {
					all = append(all, Input{Name: g["name"], Place: in})
				}
				for x := range strings.SplitSeq(g["names"], ",") {
					if n := listedName.FindStringSubmatch(x); n != nil {
						all = append(all, Input{Name: n[1], Place: in})
					}
				}
			}
		}
	}
	return useful(path, all)
}

// apiDoc is an OpenAPI or Swagger file as plain values.
type apiDoc map[string]any

func at(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

// open follows references inside the file.
func (d apiDoc) open(v any) any {
	for range 10 {
		ref, _ := at(v, "$ref").(string)
		if ref == "" {
			return v
		}
		if !strings.HasPrefix(ref, "#/") {
			return nil
		}
		v = at(map[string]any(d), strings.Split(ref[2:], "/")...)
	}
	return nil
}

// example returns a normal value, if the file gives one.
func (d apiDoc) example(v any) string {
	schema := d.open(at(v, "schema"))
	first, _ := at(schema, "enum").([]any)
	if first == nil {
		first, _ = at(v, "enum").([]any)
	}
	for _, x := range append([]any{at(v, "example"), at(schema, "example"), at(v, "default"), at(schema, "default")}, first...) {
		switch x := x.(type) {
		case string:
			if x != "" {
				return x
			}
		case float64, bool:
			return fmt.Sprint(x)
		}
	}
	for _, t := range []any{at(v, "type"), at(schema, "type")} {
		if t == "integer" || t == "number" {
			return "1"
		}
	}
	return ""
}

func (d apiDoc) fields(schema any, place string) (out []Input) {
	schema = d.open(schema)
	parts, _ := at(schema, "allOf").([]any)
	for _, s := range append([]any{schema}, parts...) {
		props, _ := at(d.open(s), "properties").(map[string]any)
		for _, n := range slices.Sorted(maps.Keys(props)) {
			out = append(out, Input{Name: n, Place: place, Example: d.example(d.open(props[n]))})
		}
	}
	return out
}

// inputs lists what the file says that an operation reads.
func (d apiDoc) inputs(path, verb string) []Input {
	item := d.open(at(map[string]any(d), "paths", path))
	op := at(item, verb)
	var all []Input
	here, _ := at(op, "parameters").([]any)
	shared, _ := at(item, "parameters").([]any)
	for _, p := range slices.Concat(here, shared) {
		p = d.open(p)
		name, _ := at(p, "name").(string)
		place, _ := at(p, "in").(string)
		switch place {
		case "body":
			all = append(all, d.fields(at(p, "schema"), "json")...)
			continue
		case "formData":
			place = "form"
		}
		all = append(all, Input{Name: name, Place: place, Example: d.example(p)})
	}
	content := at(d.open(at(op, "requestBody")), "content")
	for kind, place := range map[string]string{"application/json": "json", "application/x-www-form-urlencoded": "form"} {
		all = append(all, d.fields(at(content, kind, "schema"), place)...)
	}
	return useful("", all)
}
