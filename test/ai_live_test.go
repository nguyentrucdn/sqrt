//go:build ai

package test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sqrt/internal/ai"
	"sqrt/internal/ai/provider"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/packs"
)

type collected struct {
	findings []model.Finding
	coverage []model.Coverage
}

func (c *collected) AddFinding(f model.Finding)   { c.findings = append(c.findings, f) }
func (c *collected) AddCoverage(v model.Coverage) { c.coverage = append(c.coverage, v) }
func (c *collected) AddIgnored(int)               {}

// TestAIReview measures a real model on pairs of vulnerable and fixed samples. Set
// SQRT_AI_ADDRESS, SQRT_AI_MODEL and, for a service with a key, SQRT_AI_KEY. It costs
// money on a paid service. Results vary, so a miss is printed and does not fail the test.
func TestAIReview(t *testing.T) {
	address, name := os.Getenv("SQRT_AI_ADDRESS"), os.Getenv("SQRT_AI_MODEL")
	if name == "" {
		t.Skip("no model chosen")
	}
	kind := provider.Compatible
	if address == "" {
		kind, address = provider.Anthropic, provider.AnthropicURL
	}
	c, err := guard.AI(address)
	if err != nil {
		t.Fatal(err)
	}
	p, err := provider.New(kind, c, name, provider.Credential{Key: os.Getenv("SQRT_AI_KEY")})
	if err != nil {
		t.Fatal(err)
	}
	all, err := ai.Playbooks(packs.Builtin, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect := map[string]struct {
		file    string
		classes string
	}{
		"access-java":        {"InvoiceController.java", "A1"},
		"steps-php":          {"payment_return.php", "A10 H2"},
		"steps-csharp":       {"TransfersController.cs", "A10"},
		"input-ruby":         {"thumbs.rb app.rb", "B2"},
		"database-supabase":  {"0001_notes.sql", "A9 A1"},
		"memory-c":           {"msg.c", "G1"},
		"ai-features-python": {"app.py", "I3"},
		"behaviour-go":       {"version.go", "L1"},
	}
	found, alarms := 0, 0
	dirs, _ := filepath.Glob("testdata/ai/*")
	for _, dir := range dirs {
		sample := filepath.Base(dir)
		if only := os.Getenv("SQRT_AI_ONLY"); only != "" && !strings.Contains(sample, only) {
			continue
		}
		want, ok := expect[sample]
		if !ok {
			t.Fatalf("nothing expected for %s", sample)
		}
		prefix := strings.TrimSuffix(sample, sample[strings.LastIndex(sample, "-"):])
		var books []ai.Playbook
		for _, b := range all {
			if b.Name == prefix {
				books = append(books, b)
			}
		}
		for _, state := range []string{"vulnerable", "fixed"} {
			mode := model.Own
			if books[0].Mode == "vet" {
				mode = model.Vet
			}
			root, _ := filepath.Abs(filepath.Join(dir, state))
			out, start := &collected{}, time.Now()
			r := ai.Reviewer{Provider: p, Books: books, Tokens: 60000}
			err := r.Review(context.Background(), &model.Snapshot{Root: root, Target: model.Target{Name: "app"}}, mode,
				model.ScanResult{Coverage: []model.Coverage{{Part: "secrets", Status: model.Completed}}}, out)
			if err != nil {
				t.Fatal(err)
			}
			hit := false
			for _, f := range out.findings {
				right := strings.Contains(" "+want.classes+" ", " "+f.Class+" ") && strings.Contains(want.file, filepath.Base(f.Location.File))
				hit = hit || right
				fmt.Printf("    %s %s %s:%d %s\n      quote: %s\n      why: %s\n", f.Class, f.Severity, f.Location.File, f.Location.Line, f.Title, f.Evidence, f.Why)
			}
			if hit && state == "vulnerable" {
				found++
			} else if hit {
				alarms++
			}
			fmt.Printf("%-20s %-10s hit=%-5v reports=%d %s\n", sample, state, hit, len(out.findings), time.Since(start).Round(time.Second))
			for _, v := range out.coverage {
				fmt.Printf("    - %s\n", v.Detail)
			}
		}
	}
	fmt.Printf("RESULT %s: found %d, false alarms %d, of %d pairs\n", name, found, alarms, len(dirs))
}
