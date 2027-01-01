// Package provider talks to AI services.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"sqrt/internal/guard"
)

const (
	Anthropic  = "anthropic"
	Compatible = "compatible" // any service with OpenAI's chat completions format

	AnthropicURL = "https://api.anthropic.com"
	DefaultModel = "claude-opus-5-6"

	maxAnswer = 16000    // tokens in one answer
	maxLocal  = 6000     // the same, for a model on this computer
	maxReply  = 20 << 20 // bytes
	tries     = 4
	maxWait   = 2 * time.Minute
)

// Stop says why an answer ended.
type Stop int

const (
	Done     Stop = iota
	Tools         // it asks for tools
	CutOff        // it ended early, so nothing in it may be acted on
	Declined      // the service refused
)

// Credential is a key, or a short-lived sign-in token.
type Credential struct{ Key, Token string }

// Tool is something the model may ask us to do.
type Tool struct {
	Name, Description string
	Schema            json.RawMessage
}

// Request is the fixed start of a conversation.
type Request struct {
	System string
	Tools  []Tool
}

// Call is one request by the model. The input is not trusted.
type Call struct {
	ID, Name string
	Input    json.RawMessage
}

// Result answers a call.
type Result struct {
	ID, Text string
	Failed   bool
}

// Usage counts tokens.
type Usage struct {
	New  int // read for the first time, or written
	Seen int // the whole conversation, as the service counted it
}

// Answer is what the model said.
type Answer struct {
	Stop   Stop
	Text   string
	Calls  []Call // only when Stop is Tools
	Usage  Usage
	Forgot bool // the service dropped part of the conversation
}

// Conversation only grows: earlier messages are never changed.
type Conversation interface {
	Say(text string)
	Results(rs []Result, extra string)
	Next(ctx context.Context) (Answer, error)
}

// Provider is an AI service.
type Provider interface {
	Name() string
	Start(r Request) Conversation
}

// New returns the chosen kind of provider.
func New(kind string, c *guard.AIClient, model string, cred Credential) (Provider, error) {
	s := service{client: c, model: model, cred: cred}
	switch {
	case model == "":
		return nil, errors.New("no AI model chosen")
	case kind == Anthropic:
		return anthropic{s}, nil
	case kind == Compatible:
		return compatible{s}, nil
	}
	return nil, fmt.Errorf("unknown kind of AI service %q", kind)
}

type service struct {
	client *guard.AIClient
	model  string
	cred   Credential
}

func (s service) Name() string { return s.model }

// hide removes the credential from a message of the service.
func (s service) hide(text string) string {
	for _, k := range []string{s.cred.Key, s.cred.Token} {
		if k != "" {
			text = strings.ReplaceAll(text, k, "…")
		}
	}
	return text
}

var wait = func(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// send posts v and decodes the answer, trying again when the service is busy.
func (s service) send(ctx context.Context, path string, headers map[string]string, v, into any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		r, err := s.client.Post(ctx, path, headers, body, maxReply)
		busy := err == nil && (r.Status == 408 || r.Status == 429 || r.Status >= 500)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil && r.Status == 200:
			if json.Unmarshal(r.Body, into) != nil {
				return errors.New("the AI service gave an answer that cannot be read")
			}
			return nil
		// Waiting ten minutes several times over helps nobody.
		case err != nil && (errors.Is(err, guard.ErrTooLarge) || errors.Is(err, context.DeadlineExceeded)), err == nil && !busy, try == tries:
			if err != nil {
				return errors.New("the AI service cannot be reached: " + s.hide(err.Error()))
			}
			return fmt.Errorf("the AI service returned status %d%s", r.Status, s.hide(reason(r.Body)))
		}
		pause := max(r.RetryAfter, time.Duration(1<<try)*time.Second)
		if err := wait(ctx, min(pause, maxWait)); err != nil {
			return err
		}
	}
}

// reason finds the message in an error answer.
func reason(b []byte) string {
	var e struct{ Error struct{ Message string } }
	if json.Unmarshal(b, &e) != nil || e.Error.Message == "" {
		return ""
	}
	m := []rune(e.Error.Message)
	return ": " + string(m[:min(len(m), 200)])
}
