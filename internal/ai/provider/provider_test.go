package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sqrt/internal/guard"
)

// fake answers each request with the next reply, and keeps what it was sent.
type fake struct {
	t       *testing.T
	replies []string // "429 text" sets a status
	sent    []map[string]any
	headers []http.Header
	path    string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		f.t.Errorf("request: %v", err)
	}
	f.sent, f.headers, f.path = append(f.sent, m), append(f.headers, r.Header), r.URL.Path
	reply := f.replies[min(len(f.sent), len(f.replies))-1]
	if s, rest, ok := strings.Cut(reply, " "); ok && len(s) == 3 {
		w.WriteHeader(map[string]int{"429": 429, "401": 401, "500": 500, "400": 400}[s])
		reply = rest
	}
	io.WriteString(w, reply)
}

func start(t *testing.T, kind, model string, replies ...string) (*fake, Provider) {
	f := &fake{t: t, replies: replies}
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	c, err := guard.AI(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(kind, c, model, Credential{Key: "sk-very-secret"})
	if err != nil {
		t.Fatal(err)
	}
	wait = func(context.Context, time.Duration) error { return nil }
	return f, p
}

var request = Request{
	System: "be careful",
	Tools:  []Tool{{Name: "read", Description: "reads", Schema: json.RawMessage(`{"type":"object","properties":{},"required":[],"additionalProperties":false}`)}},
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestAnthropicConversation(t *testing.T) {
	first := `{"content":[{"type":"thinking","thinking":"","signature":"s1"},{"type":"tool_use","id":"t1","name":"read","input":{"path":"a"}},{"type":"tool_use","id":"t2","name":"read","input":{"path":"b"}}],"stop_reason":"tool_use","usage":{"input_tokens":5,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,"output_tokens":7}}`
	f, p := start(t, "anthropic", "claude-opus-5-6", first, `{"content":[{"type":"text","text":"bye"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	c := p.Start(request)
	c.Say("look")
	r, err := c.Next(context.Background())
	if err != nil || r.Stop != Tools || len(r.Calls) != 2 || r.Calls[1].ID != "t2" || string(r.Calls[1].Input) != `{"path":"b"}` {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Usage != (Usage{New: 112, Seen: 1105}) {
		t.Errorf("usage %+v", r.Usage)
	}
	c.Results([]Result{{ID: "t1", Text: "A"}, {ID: "t2", Text: "bad", Failed: true}}, "hurry")
	if r, err = c.Next(context.Background()); err != nil || r.Stop != Done || r.Text != "bye" {
		t.Fatalf("%+v %v", r, err)
	}
	h, m := f.headers[1], f.sent[1]
	if f.path != "/v1/messages" || h.Get("X-Api-Key") != "sk-very-secret" || h.Get("Anthropic-Version") != "2026-10-21" || h.Get("Anthropic-Beta") != "server-side-fallback-2026-07-01" {
		t.Errorf("%s %v", f.path, h)
	}
	if m["model"] != "claude-opus-5-6" || m["fallbacks"] != "default" || js(m["output_config"]) != `{"effort":"medium"}` || js(m["cache_control"]) != `{"type":"ephemeral"}` {
		t.Errorf("%s", js(m))
	}
	if tool := m["tools"].([]any)[0].(map[string]any); tool["strict"] != true || tool["input_schema"] == nil {
		t.Errorf("%v", tool)
	}
	msgs := m["messages"].([]any)
	if len(msgs) != 3 || !strings.Contains(js(msgs[1]), `"signature":"s1"`) {
		t.Errorf("the model's turn must be sent back unchanged: %s", js(msgs))
	}
	if got := js(msgs[2]); got != `{"content":[{"content":"A","tool_use_id":"t1","type":"tool_result"},{"content":"bad","is_error":true,"tool_use_id":"t2","type":"tool_result"},{"text":"hurry","type":"text"}],"role":"user"}` {
		t.Errorf("results = %s", got)
	}
}

func TestAnthropicStops(t *testing.T) {
	half := `"content":[{"type":"tool_use","id":"t1","name":"read","input":{}}],"usage":{}}`
	for stop, want := range map[string]Stop{"max_tokens": CutOff, "model_context_window_exceeded": CutOff, "refusal": Declined, "something_new": CutOff} {
		_, p := start(t, "anthropic", "claude-opus-5-6", `{"stop_reason":"`+stop+`",`+half)
		c := p.Start(request)
		c.Say("x")
		if r, err := c.Next(context.Background()); err != nil || r.Stop != want || len(r.Calls) != 0 {
			t.Errorf("%s: %+v %v", stop, r, err)
		}
	}
	// This answer must be thrown away and asked for again.
	f, p := start(t, "anthropic", "claude-opus-5-6", `{"stop_reason":"schema_enforcement_failed",`+half, `{"stop_reason":"end_turn","content":[],"usage":{}}`)
	c := p.Start(request)
	c.Say("x")
	if r, err := c.Next(context.Background()); err != nil || r.Stop != Done || len(f.sent) != 2 || js(f.sent[0]) != js(f.sent[1]) {
		t.Errorf("%+v %v", r, err)
	}
}

func TestOlderModelsGetNoNewSettings(t *testing.T) {
	f, p := start(t, "anthropic", "claude-haiku-4-5", `{"stop_reason":"end_turn","content":[],"usage":{}}`)
	c := p.Start(request)
	c.Say("x")
	c.Next(context.Background())
	if f.sent[0]["fallbacks"] != nil || f.sent[0]["output_config"] != nil || f.headers[0].Get("Anthropic-Beta") != "" {
		t.Errorf("%s", js(f.sent[0]))
	}
}

func TestCompatibleConversation(t *testing.T) {
	first := `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a\"}"}}]}}],"usage":{"prompt_tokens":1000,"completion_tokens":10}}`
	f, p := start(t, "compatible", "local", first, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"bye"}}],"usage":{"prompt_tokens":1100,"completion_tokens":5}}`)
	c := p.Start(request)
	c.Say("look")
	r, err := c.Next(context.Background())
	if err != nil || r.Stop != Tools || string(r.Calls[0].Input) != `{"path":"a"}` || r.Usage != (Usage{New: 1010, Seen: 1000}) {
		t.Fatalf("%+v %v", r, err)
	}
	c.Results([]Result{{ID: "c1", Text: "A"}}, "hurry")
	// This computer is free to use, so text it has already read is not counted twice.
	if r, err = c.Next(context.Background()); err != nil || r.Stop != Done || r.Text != "bye" || r.Usage != (Usage{New: 105, Seen: 1100}) {
		t.Fatalf("%+v %v", r, err)
	}
	if f.path != "/chat/completions" || f.headers[0].Get("Authorization") != "Bearer sk-very-secret" {
		t.Errorf("%s %v", f.path, f.headers[0])
	}
	if f.sent[0]["max_tokens"] != float64(maxLocal) {
		t.Errorf("an answer needs a limit: %v", f.sent[0]["max_tokens"])
	}
	msgs := js(f.sent[1]["messages"])
	for _, want := range []string{`"role":"system"`, `"tool_call_id":"c1"`, `"arguments":"{\"path\":\"a\"}"`, `"hurry"`} {
		if !strings.Contains(msgs, want) {
			t.Errorf("missing %s in %s", want, msgs)
		}
	}
}

func TestCompatibleStops(t *testing.T) {
	for reply, want := range map[string]Stop{
		`{"choices":[{"finish_reason":"length","message":{"tool_calls":[{"id":"1","function":{"name":"read","arguments":"{\"pa"}}]}}]}`: CutOff,
		`{"choices":[{"finish_reason":"content_filter","message":{}}]}`:                                                                 Declined,
		`{"choices":[{"finish_reason":"stop","message":{"refusal":"no"}}]}`:                                                             Declined,
		// Some services say "stop" although they ask for a tool.
		`{"choices":[{"finish_reason":"stop","message":{"tool_calls":[{"id":"1","function":{"name":"read","arguments":"{}"}}]}}]}`: Tools,
	} {
		_, p := start(t, "compatible", "m", reply)
		c := p.Start(request)
		c.Say("x")
		if r, err := c.Next(context.Background()); err != nil || r.Stop != want {
			t.Errorf("%s: %+v %v", reply, r, err)
		}
	}
}

func TestForgottenTextIsNoticed(t *testing.T) {
	big := strings.Repeat("some words ", 2000)
	_, p := start(t, "compatible", "m", `{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}],"usage":{"prompt_tokens":500,"completion_tokens":5}}`)
	c := p.Start(request)
	c.Say(big)
	if r, _ := c.Next(context.Background()); !r.Forgot {
		t.Error("22,000 characters cannot be 500 tokens")
	}
	_, p = start(t, "compatible", "m", `{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}],"usage":{"prompt_tokens":4500,"completion_tokens":5}}`)
	c = p.Start(request)
	c.Say(big)
	if r, _ := c.Next(context.Background()); r.Forgot {
		t.Error("nothing was forgotten")
	}
}

func TestErrors(t *testing.T) {
	ok := `{"content":[],"stop_reason":"end_turn","usage":{}}`
	f, p := start(t, "anthropic", "claude-opus-5-6", "429 slow", "500 broken", ok)
	c := p.Start(request)
	c.Say("x")
	if r, err := c.Next(context.Background()); err != nil || r.Stop != Done || len(f.sent) != 3 {
		t.Errorf("%+v %v after %d tries", r, err, len(f.sent))
	}
	for _, kind := range []string{"anthropic", "compatible"} {
		for _, reply := range []string{`401 {"error":{"message":"bad key sk-very-secret"}}`, "500 x", "not json", `{}`, `null`, `{"choices":[]}`} {
			_, p := start(t, kind, "m", reply)
			c := p.Start(request)
			c.Say("x")
			if _, err := c.Next(context.Background()); err == nil || strings.Contains(err.Error(), "sk-very-secret") {
				t.Errorf("%s %s: %v", kind, reply, err)
			}
		}
	}
	f, p = start(t, "anthropic", "m", `400 {"type":"error","error":{"type":"invalid_request_error","message":"model not found"}}`)
	c = p.Start(request)
	c.Say("x")
	if _, err := c.Next(context.Background()); err == nil || !strings.Contains(err.Error(), "model not found") || len(f.sent) != 1 {
		t.Errorf("%v after %d tries", err, len(f.sent))
	}
}

func TestOddServices(t *testing.T) {
	_, p := start(t, "compatible", "m", `{"choices":[{}]}`)
	c := p.Start(request)
	c.Say("x")
	if _, err := c.Next(context.Background()); err == nil {
		t.Error("an empty answer is not a finished review")
	}
	// Without numbers from the service, the limit works with an estimate.
	_, p = start(t, "compatible", "m", `{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`)
	c = p.Start(request)
	c.Say(strings.Repeat("word ", 3000))
	if r, err := c.Next(context.Background()); err != nil || r.Usage.New < 4000 || r.Forgot {
		t.Errorf("%+v %v", r, err)
	}
	// A count that hardly grows means that something was dropped.
	_, p = start(t, "compatible", "m", `{"choices":[{"finish_reason":"stop","message":{"content":"a"}}],"usage":{"prompt_tokens":4000,"completion_tokens":1}}`,
		`{"choices":[{"finish_reason":"stop","message":{"content":"b"}}],"usage":{"prompt_tokens":4096,"completion_tokens":1}}`)
	c = p.Start(request)
	c.Say(strings.Repeat("word ", 2500))
	c.Next(context.Background())
	c.Say(strings.Repeat("word ", 2500))
	if r, _ := c.Next(context.Background()); !r.Forgot {
		t.Error("12,500 new characters cannot be 96 tokens")
	}
}
