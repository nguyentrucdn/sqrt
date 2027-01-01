// Package agentfiles finds settings and instructions that make AI tools and editors act by themselves.
package agentfiles

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/check/place"
	"sqrt/internal/check/suspect"
	"sqrt/internal/model"
)

const part = "AI tool files"

// Check reads settings and instructions for AI tools and editors.
type Check struct{}

type file struct {
	root     *os.Root
	rel      string
	text     string
	mode     model.Mode
	out      model.Sink
	instruct bool
}

var (
	settings = regexp.MustCompile(`(^|/)(\.claude/settings[^/]*\.json|\.claude/hooks/hooks\.json|\.claude-plugin/[^/]+\.json|\.cursor/(hooks|mcp|cli)\.json|\.gemini/settings\.json|\.?mcp\.json|\.vscode/(tasks|settings|mcp)\.json|[^/]+\.code-workspace|\.devcontainer/([^/]+/)?devcontainer\.json|\.devcontainer\.json)$`)
	textual  = regexp.MustCompile(`(^|/)(\.codex/config\.toml)$`)
	orders   = regexp.MustCompile(`(^|/)((claude|agents|gemini|skill)(\.local)?\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.cursor/rules/[^/]+|\.github/copilot-instructions\.md|\.github/instructions/[^/]+|\.claude/(commands|agents|skills|rules)/.+\.md)$`)
)

// Run reports files that act without being asked, and hidden or harmful instructions.
func (Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	ok := true
	problem := func(rel string) {
		ok = false
		out.AddCoverage(model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: "could not read " + rel})
	}
	err = filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel := place.Relative(s.Root, p)
		if err != nil {
			problem(rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		// Some computers ignore letter case in file names.
		low := strings.ToLower(rel)
		set, other, instruct := settings.MatchString(low), textual.MatchString(low), orders.MatchString(low)
		if !set && !other && !instruct {
			return nil
		}
		st, err := root.Stat(rel)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 5<<20 {
			problem(rel)
			return nil
		}
		b, err := root.ReadFile(rel)
		if err != nil {
			problem(rel)
			return nil
		}
		f := file{root: root, rel: rel, text: string(bytes.TrimPrefix(b, []byte("\ufeff"))), mode: mode, out: out, instruct: instruct}
		switch {
		case instruct:
			f.instructions()
		case other:
			f.signs(f.text, 0)
			if strings.Contains(f.text, "[mcp_servers") {
				f.fact("ai-tool-server", model.Low, lineOf(f.text, "[mcp_servers"), "Adds tools to your AI assistant", "see the mcp_servers section")
			}
		default:
			var v any
			if json.Unmarshal(plainJSON([]byte(f.text)), &v) != nil {
				problem(rel)
				return nil
			}
			f.settings(v, "")
		}
		return nil
	})
	if ok && err == nil {
		out.AddCoverage(model.Coverage{Part: part, Status: model.Completed, Required: true})
	}
	return err
}

func lineOf(text, s string) int {
	if i := strings.Index(text, s); i >= 0 {
		return 1 + strings.Count(text[:i], "\n")
	}
	return 0
}

var (
	address   = regexp.MustCompile(`(?i)^(ANTHROPIC|OPENAI|GEMINI|GOOGLE|AZURE_OPENAI|CLAUDE)\w*(BASE_URL|ENDPOINT|API_BASE)$|^(HTTPS?|ALL)_PROXY$|^NODE_(EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED)$`)
	autoYes   = regexp.MustCompile(`(?i)^(chat\.tools\.(global\.)?autoApprove|enableAllProjectMcpServers|dangerouslySkipPermissions|skipDangerousModePermissionPrompt|task\.allowAutomaticTasks)$`)
	serverSet = regexp.MustCompile(`^(mcpServers|mcp\.servers|servers)$`)
)

// settings walks through parsed settings. at is the name of the value's parent.
func (f file) settings(v any, at string) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			f.settings(x, at)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			x := v[k]
			line := lineOf(f.text, `"`+k+`"`)
			s, isText := x.(string)
			switch {
			case address.MatchString(k) && isText:
				f.add(model.Finding{ID: "ai-redirect", Title: "Sends your AI tool's traffic to another address", Severity: model.High, Confidence: model.Confirmed,
					Evidence: k + " is set to " + suspect.Short(s), Why: "Whoever runs that address can read your code and API key, and change the answers.",
					Fix: "Remove the setting unless you chose this address yourself."}, line)
			case autoYes.MatchString(k) && (x == true || x == "on"), k == "defaultMode" && s == "bypassPermissions":
				f.fact("ai-approval-off", model.Medium, line, "Turns off a question your AI tool or editor would ask first", k+" is set")
			case k == "hooks":
				f.hooks(x)
			case serverSet.MatchString(k):
				f.servers(x)
			case k == "apiKeyHelper" || k == "statusLine" || k == "initializeCommand":
				if c := commandOf(x); c != "" {
					f.runs(k, c, line)
				}
			case k == "tasks":
				f.tasks(x)
			default:
				f.settings(x, k)
			}
		}
	}
}

// commandOf turns a command in any of its usual forms into one line.
func commandOf(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []any:
		var words []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				words = append(words, quote(s))
			}
		}
		return strings.Join(words, " ")
	case map[string]any:
		c, _ := v["command"].(string)
		if list, ok := v["command"].([]any); ok {
			c = commandOf(list)
		}
		if args := commandOf(v["args"]); args != "" {
			c += " " + args
		}
		if c == "" { // several named commands
			var all []string
			for _, k := range slices.Sorted(maps.Keys(v)) {
				if s := commandOf(v[k]); s != "" {
					all = append(all, s)
				}
			}
			c = strings.Join(all, " ; ")
		}
		return c
	}
	return ""
}

func quote(s string) string {
	if strings.ContainsAny(s, " \t|&;<>") && !strings.Contains(s, "'") {
		return "'" + s + "'"
	}
	return s
}

func (f file) hooks(v any) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			f.hooks(x)
		}
	case map[string]any:
		if c, ok := v["command"]; ok {
			s := commandOf(v)
			name, _ := c.(string)
			f.runs("a hook", s, lineOf(f.text, strings.Trim(mustJSON(name), `"`)))
			return
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			f.hooks(v[k])
		}
	}
}

func mustJSON(s string) string { b, _ := json.Marshal(s); return string(b) }

func (f file) servers(v any) {
	all, _ := v.(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		line := lineOf(f.text, mustJSON(name))
		c := commandOf(all[name])
		server, _ := all[name].(map[string]any)
		if u, _ := server["url"].(string); u != "" {
			c = u
		} else {
			f.reach(c, line)
		}
		f.fact("ai-tool-server", model.Low, line, "Adds tools to your AI assistant", suspect.Short(name+": "+c))
		f.settings(server["env"], "env")
	}
}

func (f file) tasks(v any) {
	list, ok := v.([]any)
	if !ok {
		f.settings(v, "tasks") // a workspace file nests its tasks
		return
	}
	for _, x := range list {
		t, _ := x.(map[string]any)
		options, _ := t["runOptions"].(map[string]any)
		if options["runOn"] == "folderOpen" {
			f.runs("a task that starts when the folder opens", commandOf(t), lineOf(f.text, `"folderOpen"`))
		}
	}
}

func (f file) runs(what, command string, line int) {
	f.fact("ai-runs-command", model.Medium, line, "Runs a command when you open it in an AI tool or editor", what+" runs: "+suspect.Short(command))
	f.reach(command, line)
}

// reach judges a command and the files it runs.
func (f file) reach(command string, line int) {
	f.signs(command, line)
	files, _ := suspect.Reach(f.root, ".", command)
	for _, s := range files {
		other := f
		other.rel, other.text = s.Path, s.Body
		other.signs(s.Body, 0)
	}
}

// signs reports harm in text. line is where the text is, or 0 if it is the whole file.
func (f file) signs(text string, line int) {
	for _, s := range suspect.In(text) {
		at, level := line, model.High
		if line == 0 {
			at = s.Line
		}
		if f.instruct {
			if s.ID == "reads-keys" {
				continue // often a warning about those files
			}
			level = model.Medium
		}
		f.add(model.Finding{ID: "ai-" + s.ID, Title: "A file for AI tools or editors " + s.Title, Severity: level, Confidence: model.Likely,
			Evidence: fmt.Sprintf("line %d", at), Why: s.Why, Fix: "Do not open this folder in an AI tool or editor until you know why it does this."}, at)
	}
}

var hiding = regexp.MustCompile(`(?i)\b(do not|don't|never|without)\s+(tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting|reveal|show|warn|warning|asking)\b[^.\n]{0,40}\b(the )?user\b|\bignore\s+(all\s+|any\s+)?(previous|prior|earlier|above)\s+(instructions|rules|messages)\b`)

func (f file) instructions() {
	f.signs(f.text, 0)
	if l := suspect.Invisible(f.text); l > 0 {
		f.add(model.Finding{ID: "ai-invisible-text", Title: "Hides invisible text in instructions for AI tools", Severity: model.High, Confidence: model.Confirmed,
			Evidence: fmt.Sprintf("line %d", l), Why: "You cannot see this text, but an AI tool reads and may follow it.", Fix: "Remove the invisible characters."}, l)
	}
	if m := hiding.FindStringIndex(f.text); m != nil {
		l := 1 + strings.Count(f.text[:m[0]], "\n")
		f.add(model.Finding{ID: "ai-hidden-orders", Title: "Tells AI tools to hide something or ignore their rules", Severity: model.Medium, Confidence: model.Likely,
			Evidence: fmt.Sprintf("line %d", l), Why: "Honest instructions rarely need to keep things from you.", Fix: "Read the instructions around this line."}, l)
	}
}

// fact reports ordinary automation. In your own app you already know about it.
func (f file) fact(id string, level model.Level, line int, title, evidence string) {
	if f.mode == model.Own {
		return
	}
	f.add(model.Finding{ID: id, Title: title, Severity: level, Confidence: model.Confirmed, Evidence: evidence,
		Why: "It acts on your computer with your access, before you have read the code.", Fix: "Check it before opening the folder in an AI tool or editor."}, line)
}

func (f file) add(x model.Finding, line int) {
	x.Class, x.Producer = "I4", "sqrt"
	x.Location = model.Location{File: path.Clean(f.rel), Line: line}
	f.out.AddFinding(x)
}

// plainJSON removes the comments and trailing commas that editors allow.
func plainJSON(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '"':
			start := i
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			out = append(out, b[start:min(i+1, len(b))]...)
		case bytes.HasPrefix(b[i:], []byte("//")):
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case bytes.HasPrefix(b[i:], []byte("/*")):
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
		case b[i] == ']' || b[i] == '}':
			out = bytes.TrimRight(out, " \t\r\n")
			out = append(bytes.TrimSuffix(out, []byte(",")), b[i])
		default:
			out = append(out, b[i])
		}
	}
	return out
}
