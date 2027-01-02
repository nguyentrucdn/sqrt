package access

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	apiFile  = regexp.MustCompile(`(?i)(^|/)[^/]*(openapi|swagger)[^/]*\.(json|ya?ml)$`)
	apiMark  = regexp.MustCompile(`(?m)^[\s{]*["']?(openapi|swagger)["']?\s*:`)
	yamlKey  = regexp.MustCompile(`^( *)["']?([^"'#:\s][^"':]*|/[^"']*?)["']?\s*:\s*(#.*|\{.*)?$`)
	apiVerbs = regexp.MustCompile(`^(get|post|put|patch|delete)$`)
)

func isOpenAPI(p string) bool { return apiFile.MatchString(p) }

// openAPI reads routes from an OpenAPI or Swagger file. For YAML it only follows the
// indentation of the "paths" part, which is enough to list routes.
func openAPI(f source) (out []Route) {
	if !apiMark.MatchString(f.text) {
		return nil
	}
	var doc apiDoc
	add := func(method, base, p string, line int) {
		out = append(out, Route{Method: strings.ToUpper(method), Path: join(base, p), File: f.name, Line: line, FoundBy: "openapi", Inputs: doc.inputs(p, method)})
	}
	var v struct {
		BasePath string
		Paths    map[string]map[string]json.RawMessage
	}
	if strings.HasSuffix(strings.ToLower(f.name), ".json") {
		if json.Unmarshal([]byte(f.text), &v) != nil {
			return nil
		}
		json.Unmarshal([]byte(f.text), &doc)
		for p, item := range v.Paths {
			for m := range item {
				if apiVerbs.MatchString(m) {
					add(m, v.BasePath, p, 0)
				}
			}
		}
		return out
	}
	tree, _ := parseYAML(f.text).(map[string]any)
	doc = tree
	inside, route, routeDepth := false, "", 0
	for i, l := range strings.Split(f.text, "\n") {
		m := yamlKey.FindStringSubmatch(strings.TrimRight(l, " \r"))
		if m == nil {
			continue
		}
		depth, key := len(m[1]), m[2]
		switch {
		case depth == 0:
			inside, route = key == "paths", ""
		case !inside:
		case strings.HasPrefix(key, "/") && (route == "" || depth == routeDepth):
			route, routeDepth = key, depth
		case route != "" && depth > routeDepth && depth <= routeDepth+4 && apiVerbs.MatchString(key):
			add(key, "", route, i+1)
		}
	}
	return out
}
