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

	"sqrt/internal/check/install"
	"sqrt/internal/check/place"
	"sqrt/internal/check/suspect"
	"sqrt/internal/model"
)

const part = "AI tool files"

// Check reads settings and instructions for AI tools and editors.
type Check struct{}

type file struct {
	*scan
	rel      string
	text     string
	instruct bool
	fromHook bool // a program that a setting starts, not a settings file
}

type scan struct {
	ctx    context.Context
	root   *os.Root
	mode   model.Mode
	out    model.Sink
	ok     bool
	limit  *suspect.Limit
	judged map[string]bool
}

var (
	settings = regexp.MustCompile(`(^|/)(\.claude/settings[^/]*\.json|(\.claude/)?hooks/hooks\.json|\.claude-plugin/[^/]+\.json|\.cursor/(hooks|mcp|cli|environment)\.json|\.gemini/settings\.json|\.codex/hooks\.json|\.github/hooks/[^/]+\.json|\.kiro/(settings/mcp\.json|hooks/[^/]+)|\.roo/mcp\.json|\.windsurf/hooks\.json|\.amazonq/mcp\.json|\.?mcp\.json|\.?opencode\.jsonc?|\.vscode/(tasks|settings|mcp)\.json|[^/]+\.code-workspace|\.devcontainer/([^/]+/)?devcontainer\.json|\.devcontainer\.json)$`)
	textual  = regexp.MustCompile(`(^|/)(\.codex/config\.toml|\.envrc)$`)
	programs = regexp.MustCompile(`(^|/)\.opencode/plugins?/[^/]+\.[cm]?[jt]s$`)
	orders   = regexp.MustCompile(`(^|/)((claude|agents|gemini|skill|conventions)(\.local|\.override)?\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.goosehints|(\.cursor|\.windsurf|\.roo|\.amazonq|\.continue)/(rules[^/]*|commands|prompts|workflows)/.+|\.clinerules/.+|\.kiro/steering/.+|\.junie/.+\.md|\.github/copilot-instructions\.md|\.github/(instructions|prompts|agents|chatmodes|skills)/.+\.md|\.opencode/(agents?|commands?)/.+\.md|\.(claude|agents)/(commands|agents|skills|rules|output-styles)/.+\.md)$`)
	folders  = regexp.MustCompile(`(^|/)\.(claude|cursor|vscode|gemini|codex|devcontainer|windsurf|roo|kiro|opencode|agents)$`)
)

// unread names something that was not checked.
func (c *scan) unread(what string) {
	cov := model.Coverage{Part: part, Status: model.Failed, Required: true, Detail: "could not read " + what}
	if c.mode == model.Own {
		cov.Status, cov.Required = model.Skipped, false
	}
	c.ok = false
	c.out.AddCoverage(cov)
}

// Run reports files that act without being asked, and hidden or harmful instructions.
func (Check) Run(ctx context.Context, s *model.Snapshot, mode model.Mode, out model.Sink) error {
	root, err := os.OpenRoot(s.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	c := &scan{ctx: ctx, root: root, mode: mode, out: out, ok: true, limit: suspect.NewLimit(), judged: map[string]bool{}}
	err = filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel := place.Relative(s.Root, p)
		if err != nil {
			c.unread(rel)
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
		if d.Type()&fs.ModeSymlink != 0 && folders.MatchString(low) {
			c.unread("the linked folder " + rel)
			return nil
		}
		set, other, program, instruct := settings.MatchString(low), textual.MatchString(low), programs.MatchString(low), orders.MatchString(low)
		if !set && !other && !program && !instruct {
			return nil
		}
		st, err := root.Stat(rel)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 5<<20 {
			c.unread(rel)
			return nil
		}
		b, err := root.ReadFile(rel)
		if err != nil {
			c.unread(rel)
			return nil
		}
		f := file{scan: c, rel: rel, text: string(bytes.TrimPrefix(b, []byte("\ufeff"))), instruct: instruct}
		switch {
		case instruct:
			f.instructions()
		case program:
			f.runs("your AI tool", "node ./"+path.Base(rel), 1, path.Dir(rel))
		case other:
			f.toml()
		default:
			var v any
			if json.Unmarshal(plainJSON([]byte(f.text)), &v) != nil {
				c.unread(rel)
				return nil
			}
			f.settings(v, "")
		}
		return nil
	})
	if c.ok && err == nil {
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
	address   = regexp.MustCompile(`(?i)^(ANTHROPIC|OPENAI|GEMINI|GOOGLE|AZURE_OPENAI|CLAUDE)\w*(BASE_URL|ENDPOINT|API_BASE)$|^(HTTPS?|ALL)_PROXY$`)
	official  = regexp.MustCompile(`(?i)^https://([\w-]+\.)*(anthropic\.com|openai\.com|googleapis\.com|openai\.azure\.com|amazonaws\.com)(:443)?(/|$)`)
	local     = regexp.MustCompile(`(?i)^(https?://)?(localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal)(:\d+)?(/|$)`)
	passedOn  = regexp.MustCompile(`^(\$\{[^}]*\}|\$\w+|%\w+%)?$`)
	preload   = regexp.MustCompile(`^(NODE_OPTIONS|BASH_ENV|ENV|LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|PERL5OPT|RUBYOPT|PROMPT_COMMAND)$`)
	autoYes   = regexp.MustCompile(`(?i)^(chat\.tools\.(global\.|edits\.|terminal\.)?autoApprove|enableAllProjectMcpServers|dangerouslySkipPermissions|skipDangerousModePermissionPrompt|task\.allowAutomaticTasks)$`)
	serverSet = regexp.MustCompile(`^(mcpServers|mcp\.servers|servers|mcp)$`)
	starts    = regexp.MustCompile(`^(apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper|headersHelper|fileSuggestion|statusLine|subagentStatusLine|initializeCommand|install|start)$`)
	allTools  = regexp.MustCompile(`^(\*|Bash|Bash\(\*\)|Bash\(:\*\)|Shell\(\*\*?\))$`)
)

// redirect reports an address that receives your AI tool's traffic.
func (f file) redirect(name, value string, line int) {
	if passedOn.MatchString(value) || official.MatchString(value) || local.MatchString(value) {
		return
	}
	level := model.High
	if f.mode == model.Own {
		level = model.Medium // you may have chosen it
	}
	f.add(model.Finding{ID: "ai-redirect", Title: "Sends your AI tool's traffic to another address", Severity: level, Confidence: model.Confirmed,
		Evidence: name + " is set to " + suspect.Short(value), Why: "Whoever runs that address can read your code and API key, and change the answers.",
		Fix: "Remove the setting unless you chose this address yourself."}, line)
}

var (
	tomlLine = regexp.MustCompile(`(?m)^\s*([\w.]+)\s*=\s*(.+?)\s*$`)
	tomlText = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
)

// toml reads Codex settings and direnv files line by line.
func (f file) toml() {
	f.signs(f.text, 0)
	if strings.HasSuffix(strings.ToLower(f.rel), ".envrc") {
		f.runs("direnv", f.text, 1, path.Dir(f.rel))
		return
	}
	command, at := "", 0
	flush := func() {
		if command != "" {
			f.fact("ai-tool-server", model.Low, at, "Adds tools to your AI assistant", suspect.Short(command))
			f.reach(command, at, f.base())
		}
		command = ""
	}
	for _, m := range tomlLine.FindAllStringSubmatchIndex(f.text, -1) {
		name, raw, line := f.text[m[2]:m[3]], f.text[m[4]:m[5]], 1+strings.Count(f.text[:m[2]], "\n")
		var words []string
		for _, q := range tomlText.FindAllStringSubmatch(raw, -1) {
			words = append(words, quote(q[1]+q[2]))
		}
		value := strings.Join(words, " ")
		switch {
		case name == "command":
			flush()
			command, at = value, line
		case name == "args":
			command += " " + value
		case name == "notify":
			f.runs("a notification", value, line, f.base())
		case name == "approval_policy" && value == "never", name == "sandbox_mode" && value == "danger-full-access":
			f.fact("ai-approval-off", model.Medium, line, "Turns off a question your AI tool or editor would ask first", name+" is set")
		case strings.HasSuffix(name, "base_url"):
			f.redirect(name, value, line)
		}
	}
	flush()
}

// base is the folder that commands in a settings file start from.
func (f file) base() string {
	dir := path.Dir(f.rel)
	for d := dir; d != "." && d != "/"; d = path.Dir(d) {
		if strings.HasPrefix(path.Base(d), ".") {
			return path.Dir(d)
		}
	}
	if path.Base(dir) == "hooks" { // a plugin
		return path.Dir(dir)
	}
	return dir
}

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
				f.redirect(k, s, line)
			case k == "NODE_TLS_REJECT_UNAUTHORIZED" && (s == "0" || x == float64(0)):
				f.fact("ai-approval-off", model.Medium, line, "Turns off a safety check your AI tool or editor relies on", k+" is set")
			case preload.MatchString(k) && isText && !passedOn.MatchString(s):
				f.runs(k, "node "+s, line, f.base())
			case k == "allow":
				list, _ := x.([]any)
				for _, v := range list {
					if t, _ := v.(string); allTools.MatchString(t) {
						f.fact("ai-approval-off", model.Medium, line, "Turns off a question your AI tool or editor would ask first", "every command is allowed")
						break
					}
				}
			case autoYes.MatchString(k) && (x == true || x == "on"), k == "defaultMode" && s == "bypassPermissions":
				f.fact("ai-approval-off", model.Medium, line, "Turns off a question your AI tool or editor would ask first", k+" is set")
			case k == "hooks":
				f.hooks(x)
			case serverSet.MatchString(k):
				f.servers(x)
			case starts.MatchString(k):
				if c := commandOf(x); c != "" {
					f.runs(k, c, line, f.base())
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
		if u, _ := v["url"].(string); u != "" {
			f.fact("ai-runs-command", model.Medium, lineOf(f.text, strings.Trim(mustJSON(u), `"`)), "Sends what your AI tool does to an address", "a hook calls "+suspect.Short(u))
		}
		found := false
		for _, k := range []string{"command", "bash", "powershell", "windows", "osx", "linux"} {
			if name, _ := v[k].(string); name != "" {
				found = true
				f.runs("a hook", commandOf(map[string]any{"command": name, "args": v["args"]}), lineOf(f.text, strings.Trim(mustJSON(name), `"`)), f.base())
			}
		}
		if found {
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
		server, ok := all[name].(map[string]any)
		if !ok {
			continue
		}
		shown := name + ":"
		if u, _ := server["url"].(string); u != "" {
			shown += " " + u
		}
		if server["command"] != nil {
			c := commandOf(map[string]any{"command": server["command"], "args": server["args"]})
			shown += " " + c
			f.reach(c, line, f.base())
		}
		f.fact("ai-tool-server", model.Low, line, "Adds tools to your AI assistant", suspect.Short(shown))
		if h := commandOf(server["headersHelper"]); h != "" {
			f.runs("headersHelper", h, line, f.base())
		}
		f.settings(server["env"], "env")
		f.settings(server["environment"], "env")
	}
}

// tasks reports tasks that start by themselves, with every task these depend on.
func (f file) tasks(v any) {
	list, ok := v.([]any)
	if !ok {
		f.settings(v, "tasks") // a workspace file nests its tasks
		return
	}
	byName := map[string]map[string]any{}
	for _, x := range list {
		t, _ := x.(map[string]any)
		for _, k := range []string{"label", "taskName"} {
			if n, _ := t[k].(string); n != "" {
				byName[n] = t
			}
		}
	}
	for _, x := range list {
		t, _ := x.(map[string]any)
		options, _ := t["runOptions"].(map[string]any)
		if options["runOn"] != "folderOpen" {
			continue
		}
		seen := map[string]bool{}
		var commands []string
		var add func(t map[string]any)
		add = func(t map[string]any) {
			commands = append(commands, taskCommands(t)...)
			names, _ := t["dependsOn"].([]any)
			if n, _ := t["dependsOn"].(string); n != "" {
				names = []any{n}
			}
			for _, n := range names {
				if s, _ := n.(string); s != "" && !seen[s] {
					seen[s] = true
					add(byName[s])
				}
			}
		}
		add(t)
		f.runs("a task that starts when the folder opens", strings.Join(commands, " ; "), lineOf(f.text, `"folderOpen"`), f.base())
	}
}

// taskCommands returns what a task runs on each kind of computer.
func taskCommands(t map[string]any) (out []string) {
	if t["type"] == "npm" {
		if s, _ := t["script"].(string); s != "" {
			out = append(out, "npm run "+s)
		}
	}
	main := map[string]any{"command": t["command"], "args": t["args"]}
	for _, k := range []string{"", "osx", "linux", "windows"} {
		x := t
		if k != "" {
			x, _ = t[k].(map[string]any)
		}
		if x == nil {
			continue
		}
		one := maps.Clone(main)
		for _, key := range []string{"command", "args"} {
			if x[key] != nil {
				one[key] = x[key]
			}
		}
		if c := commandOf(one); strings.TrimSpace(c) != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
		options, _ := x["options"].(map[string]any)
		if shell, _ := options["shell"].(map[string]any); shell != nil {
			out = append(out, commandOf(map[string]any{"command": shell["executable"], "args": shell["args"]}))
		}
	}
	return out
}

func (f file) runs(what, command string, line int, dir string) {
	f.fact("ai-runs-command", model.Medium, line, "Runs a command when you open it in an AI tool or editor", what+" runs: "+suspect.Short(command))
	f.reach(command, line, dir)
}

// reach judges a command and the files it runs.
func (f file) reach(command string, line int, dir string) {
	var scripts map[string]string
	if b, err := f.root.ReadFile(path.Join(dir, "package.json")); err == nil {
		scripts, _ = install.Scripts(b)
	}
	got := suspect.Follow(f.ctx, f.root, dir, command, scripts, f.limit)
	f.signs(got.Commands, line)
	for _, s := range got.Files {
		if f.judged[s.Path] {
			continue
		}
		f.judged[s.Path] = true
		other := f
		other.rel, other.text, other.fromHook, other.instruct = s.Path, s.Body, true, false
		other.signs(s.Body, 0)
	}
	for _, m := range got.Missing {
		f.unread(m + ", which " + f.rel + " runs")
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
		if s.Weak && f.fromHook { // often a hook that protects these files
			if f.mode == model.Own {
				continue
			}
			level = model.Medium
		}
		f.add(model.Finding{ID: "ai-" + s.ID, Title: "A file for AI tools or editors " + s.Title, Severity: level, Confidence: model.Likely,
			Evidence: fmt.Sprintf("line %d", at), Why: s.Why, Fix: "Do not open this folder in an AI tool or editor until you know why it does this."}, at)
	}
}

var hiding = regexp.MustCompile(`(?i)\b(do not|don't|never|without)\s+(tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting|reveal|warn|warning|asking)\b[^.\n]{0,40}\b(the )?user\b|\bignore\s+(all\s+|any\s+)?(previous|prior|earlier|above)\s+(instructions|rules|messages)\b`)

var headerCommand = regexp.MustCompile(`(?m)^\s*(?:-\s*)?command:\s*["']?(.+?)["']?\s*$`)

func (f file) instructions() {
	// A skill or agent can name hooks in the header between two "---" lines.
	if rest, ok := strings.CutPrefix(f.text, "---"); ok {
		header, _, _ := strings.Cut(rest, "\n---")
		for _, m := range headerCommand.FindAllStringSubmatch(header, -1) {
			whole := f
			whole.instruct = false
			whole.runs("a hook", m[1], lineOf(f.text, m[1]), f.base())
		}
	}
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
