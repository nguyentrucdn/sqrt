package provider

import (
	"context"
	"encoding/json"
	"errors"
)

type compatible struct{ service }

type compatibleChat struct {
	service
	body     object
	messages []object
	sent     int // bytes of text so far
	before   int // the same, at the last answer
	seen     int // tokens the service has already read
}

type function struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type toolCall struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"`
	Function function `json:"function"`
}

func (c compatible) Start(r Request) Conversation {
	tools := []object{}
	for _, t := range r.Tools {
		tools = append(tools, object{"type": "function", "function": object{"name": t.Name, "description": t.Description, "parameters": t.Schema}})
	}
	body := object{"model": c.model, "tools": tools}
	// Without a limit, a small model can go on for an hour. OpenAI renamed the setting.
	switch {
	case c.client.Host() == "api.openai.com":
		body["max_completion_tokens"] = maxAnswer
	case c.client.Local():
		body["max_tokens"] = maxLocal
	default:
		body["max_tokens"] = maxAnswer
	}
	return &compatibleChat{service: c.service, sent: len(r.System),
		body: body, messages: []object{{"role": "system", "content": r.System}}}
}

func (c *compatibleChat) add(m object, text string) {
	c.messages = append(c.messages, m)
	c.sent += len(text)
}

func (c *compatibleChat) Say(text string) { c.add(object{"role": "user", "content": text}, text) }

func (c *compatibleChat) Results(rs []Result, extra string) {
	for _, r := range rs {
		c.add(object{"role": "tool", "tool_call_id": r.ID, "content": r.Text}, r.Text)
	}
	if extra != "" {
		c.Say(extra)
	}
}

func (c *compatibleChat) Next(ctx context.Context) (a Answer, err error) {
	c.body["messages"] = c.messages
	headers := map[string]string{}
	if c.cred.Key != "" {
		headers["authorization"] = "Bearer " + c.cred.Key
	}
	var r struct {
		Choices []struct {
			Reason  string `json:"finish_reason"`
			Message struct {
				Content, Refusal string
				Calls            []toolCall `json:"tool_calls"`
			}
		}
		Usage struct {
			Prompt  int `json:"prompt_tokens"`
			Output  int `json:"completion_tokens"`
			Details struct {
				Cached int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		}
	}
	if err := c.send(ctx, "/chat/completions", headers, c.body, &r); err != nil {
		return a, err
	}
	if len(r.Choices) == 0 {
		return a, errors.New("the AI service gave an answer that cannot be read")
	}
	m, reason, prompt := r.Choices[0].Message, r.Choices[0].Reason, r.Usage.Prompt
	if reason == "" && m.Content == "" && len(m.Calls) == 0 && m.Refusal == "" {
		return a, errors.New("the AI service gave an empty answer")
	}
	if prompt == 0 { // it does not count, so the limit needs an estimate
		prompt = c.sent / 3
		r.Usage.Output = len(m.Content)/3 + 100*len(m.Calls)
	}
	// Some services silently drop the oldest text when it does not fit. Code and
	// English take at most about 6 bytes for a token.
	a.Forgot = prompt < c.sent/12 || prompt < c.seen || c.seen > 0 && prompt-c.seen < (c.sent-c.before)/12
	c.before = c.sent
	known := r.Usage.Details.Cached
	if c.client.Local() {
		known = max(known, min(c.seen, prompt))
	}
	a.Usage = Usage{New: prompt - known + r.Usage.Output, Seen: prompt}
	c.seen = prompt
	a.Text = m.Content
	switch {
	case reason == "length":
		a.Stop = CutOff
	case reason == "content_filter" || m.Refusal != "":
		a.Stop = Declined
	case len(m.Calls) > 0:
		a.Stop = Tools
		for _, call := range m.Calls {
			a.Calls = append(a.Calls, Call{ID: call.ID, Name: call.Function.Name, Input: json.RawMessage(call.Function.Arguments)})
		}
	}
	reply := object{"role": "assistant", "content": m.Content}
	if a.Stop == Tools {
		for i := range m.Calls {
			m.Calls[i].Type = "function"
		}
		reply["tool_calls"] = m.Calls
	}
	c.add(reply, m.Content)
	return a, nil
}
