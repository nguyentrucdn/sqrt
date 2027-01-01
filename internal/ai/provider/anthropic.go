package provider

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type anthropic struct{ service }

type object = map[string]any

type anthropicChat struct {
	service
	body     object
	headers  map[string]string
	messages []object
}

func startsWith(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func (a anthropic) Start(r Request) Conversation {
	tools := []object{}
	for _, t := range r.Tools {
		tools = append(tools, object{"name": t.Name, "description": t.Description, "input_schema": t.Schema, "strict": true})
	}
	c := &anthropicChat{service: a.service, headers: map[string]string{"anthropic-version": "2026-10-21"}, body: object{
		"model": a.model, "max_tokens": maxAnswer, "system": r.System, "tools": tools,
		// Earlier messages are then read from a cache, at a fraction of the price.
		"cache_control": object{"type": "ephemeral"},
	}}
	if a.cred.Token != "" {
		c.headers["authorization"] = "Bearer " + a.cred.Token
	} else {
		c.headers["x-api-key"] = a.cred.Key
	}
	// Older models reject these settings.
	fallback := startsWith(a.model, "claude-opus-5", "claude-fable-5", "claude-sonnet-5-")
	if fallback || startsWith(a.model, "claude-haiku-5", "claude-sonnet-5") {
		c.body["output_config"] = object{"effort": "medium"}
	}
	if fallback { // security topics are sometimes declined; another model then answers
		c.headers["anthropic-beta"] = "server-side-fallback-2026-07-01"
		c.body["fallbacks"] = "default"
	}
	return c
}

func (c *anthropicChat) Say(text string) {
	c.messages = append(c.messages, object{"role": "user", "content": text})
}

func (c *anthropicChat) Results(rs []Result, extra string) {
	var blocks []object
	for _, r := range rs {
		b := object{"type": "tool_result", "tool_use_id": r.ID, "content": r.Text}
		if r.Failed {
			b["is_error"] = true
		}
		blocks = append(blocks, b)
	}
	if extra != "" {
		blocks = append(blocks, object{"type": "text", "text": extra})
	}
	c.messages = append(c.messages, object{"role": "user", "content": blocks})
}

func (c *anthropicChat) Next(ctx context.Context) (a Answer, err error) {
	c.body["messages"] = c.messages
	for again := true; ; again = false {
		var r struct {
			Content    []json.RawMessage
			StopReason string `json:"stop_reason"`
			Usage      struct {
				Input   int `json:"input_tokens"`
				Written int `json:"cache_creation_input_tokens"`
				Read    int `json:"cache_read_input_tokens"`
				Output  int `json:"output_tokens"`
			}
		}
		if err := c.send(ctx, "/v1/messages", c.headers, c.body, &r); err != nil {
			return a, err
		}
		if r.StopReason == "" {
			return a, errors.New("the AI service gave an answer that cannot be read")
		}
		a.Usage.New += r.Usage.Input + r.Usage.Written + r.Usage.Output
		a.Usage.Seen = r.Usage.Input + r.Usage.Written + r.Usage.Read
		if r.StopReason == "schema_enforcement_failed" && again {
			continue // nothing in this answer may be used; asking again can work
		}
		for _, raw := range r.Content {
			var b struct {
				Type, Text, ID, Name string
				Input                json.RawMessage
			}
			if json.Unmarshal(raw, &b) != nil {
				return a, errors.New("the AI service gave an answer that cannot be read")
			}
			switch b.Type {
			case "text":
				a.Text += b.Text
			case "tool_use":
				a.Calls = append(a.Calls, Call{ID: b.ID, Name: b.Name, Input: b.Input})
			}
		}
		switch r.StopReason {
		case "tool_use":
			a.Stop = Tools
		case "end_turn", "stop_sequence":
			a.Stop = Done
		case "refusal":
			a.Stop = Declined
		default:
			a.Stop = CutOff
		}
		if a.Stop != Tools {
			a.Calls = nil
		}
		if len(r.Content) > 0 {
			c.messages = append(c.messages, object{"role": "assistant", "content": r.Content})
		}
		return a, nil
	}
}
