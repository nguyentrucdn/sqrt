package ai

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sqrt/internal/ai/view"
	"sqrt/internal/model"
)

const (
	maxPlaybook  = 20000 // bytes
	maxPlaybooks = 30
)

// Playbook tells the AI what to look for. It is only text: it cannot add tools.
type Playbook struct {
	Name, Title string
	Pack        string // empty for ours
	Classes     []string
	Mode        string // own, vet or both
	Text        string
	files       *regexp.Regexp // relevant if a file name matches
	words       *regexp.Regexp // and some file contains these
}

var (
	classID  = regexp.MustCompile(`^[A-L]\d+$`)
	bookName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
)

// Playbooks reads */playbooks/*.md from our packs, then playbooks/*.md from each extra folder.
func Playbooks(builtin fs.FS, extra []string) (books []Playbook, err error) {
	names, err := fs.Glob(builtin, "*/playbooks/*.md")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := fs.ReadFile(builtin, n)
		if err != nil {
			return nil, err
		}
		p, err := parse(n, string(b))
		if err != nil {
			return nil, err
		}
		books = append(books, p)
	}
	for _, dir := range extra {
		files, _ := filepath.Glob(filepath.Join(dir, "playbooks", "*.md"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			p, err := parse(filepath.ToSlash(f), string(b))
			if err != nil {
				return nil, err
			}
			p.Pack = filepath.Base(filepath.Clean(dir))
			books = append(books, p)
		}
	}
	if len(books) > maxPlaybooks {
		return nil, fmt.Errorf("%d playbooks are more than the limit of %d", len(books), maxPlaybooks)
	}
	return books, nil
}

func parse(file, text string) (Playbook, error) {
	p := Playbook{Name: strings.TrimSuffix(path.Base(file), ".md")}
	fail := func(why string) (Playbook, error) { return p, fmt.Errorf("playbook %s: %s", file, why) }
	if len(text) > maxPlaybook {
		return fail("is too long")
	}
	head, body, ok := strings.Cut(strings.ReplaceAll(text, "\r\n", "\n"), "\n---\n")
	if !ok {
		return fail("needs a line with --- between its settings and its text")
	}
	for l := range strings.Lines(head) {
		key, value, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if !ok {
			return fail("cannot read the line " + strings.TrimSpace(l))
		}
		var err error
		switch key {
		case "title":
			p.Title = value
		case "classes":
			p.Classes = strings.Fields(value)
		case "mode":
			p.Mode = value
		case "files":
			p.files, err = regexp.Compile(value)
		case "words":
			p.words, err = regexp.Compile(value)
		default:
			return fail("unknown setting " + key)
		}
		if err != nil {
			return fail(err.Error())
		}
	}
	p.Text = strings.TrimSpace(body)
	switch {
	case !bookName.MatchString(p.Name):
		return fail("its file name may only have small letters, digits and -")
	case p.Title == "" || p.Text == "" || len(p.Classes) == 0:
		return fail("needs a title, classes and a text")
	case slices.ContainsFunc(p.Classes, func(c string) bool { return !classID.MatchString(c) }):
		return fail("classes look like A1")
	case !slices.Contains([]string{"own", "vet", "both"}, p.Mode):
		return fail("mode must be own, vet or both")
	}
	return p, nil
}

// relevant returns the playbooks that fit the mode and the files.
func relevant(ctx context.Context, books []Playbook, mode model.Mode, v *view.View) (out []Playbook, err error) {
	var fits []Playbook
	var qs []view.Question
	for _, b := range books {
		if b.Mode == "both" || b.Mode == string(mode) {
			fits = append(fits, b)
			qs = append(qs, view.Question{Name: b.files, Text: b.words})
		}
	}
	yes, err := v.Ask(ctx, qs)
	if err != nil {
		return nil, err
	}
	for i, b := range fits {
		if yes[i] {
			out = append(out, b)
		}
	}
	if len(books) > 0 && len(v.Files()) == 0 {
		return nil, errors.New("there are no files to read")
	}
	return out, nil
}
