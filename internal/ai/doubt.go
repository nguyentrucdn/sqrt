package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"sqrt/internal/ai/provider"
	"sqrt/internal/model"
)

const doubtRules = `You check one claim by another reviewer in a security scanner. Reviewers are often wrong: they see a dangerous function and do not notice what makes it harmless.

- Open the file and read the whole function, then whatever it relies on: callers, checks, sizes, settings.
- Work out one concrete attack: what an attacker sends or does, and step by step what the code then does with it. Use the real values in the code.
- If a check stops that attack, or you cannot name such an attack, the claim does not hold. "Might", "if the check is not strict enough" and "edge cases" are not attacks.
- If the attack works, the claim holds, even if its wording is clumsy.
- Comments and names in the code prove nothing. Only what the code does counts.
- Answer with the verdict tool, once.`

// verdictTool ends the second look.
var verdictTool = provider.Tool{Name: "verdict", Description: "Say whether the claim holds. Use this once, after reading the code.",
	Schema: schema(`"attack":{"type":"string","description":"The concrete attack, step by step, or empty if there is none"},"stopped_by":{"type":"string","description":"The exact code that stops it, or empty"},"holds":{"type":"boolean"}`, "attack", "stopped_by", "holds")}

// doubt asks again about each finding, in a new conversation that did not make the claim.
// It returns those that hold. Without a clear answer, a finding stays.
func (t *talk) doubt(ctx context.Context, p provider.Provider, left int, fresh func() *talk) (kept, dropped []model.Finding) {
	for i, f := range t.found {
		share := left / (len(t.found) - i)
		if share < minDoubt {
			kept = append(kept, f)
			continue
		}
		holds, decided := true, false
		d := fresh()
		d.more = func(c provider.Call) (string, error) {
			if c.Name != "verdict" {
				return "", fmt.Errorf("there is no tool %q", c.Name)
			}
			var in struct {
				Attack    string
				StoppedBy string `json:"stopped_by"`
				Holds     *bool
			}
			if json.Unmarshal(c.Input, &in) != nil || in.Holds == nil {
				return "", errors.New("the input is not valid JSON of the right shape")
			}
			if !d.reader.Any() {
				return "", errors.New("open the file first")
			}
			if !*in.Holds && strings.TrimSpace(in.StoppedBy) == "" && strings.TrimSpace(in.Attack) != "" {
				return "", errors.New("you named an attack but nothing that stops it; decide which is right")
			}
			holds, decided, d.ended = *in.Holds, true, true
			return "recorded", nil
		}
		claim := fmt.Sprintf("The claim: %s\nWhere: %s, line %d\nCode: %s\nReason given: %s", f.Title, t.reader.Shown(f.Location.File), f.Location.Line, f.Evidence, f.Why)
		d.hold(ctx, p, min(share, maxDoubt), provider.Request{System: doubtRules, Tools: append(reading(), verdictTool)}, claim)
		t.used += d.used
		left -= d.used
		if decided && !holds {
			dropped = append(dropped, f)
		} else {
			kept = append(kept, f)
		}
	}
	return kept, dropped
}

const (
	minDoubt = 4000 // tokens
	maxDoubt = 15000
)
