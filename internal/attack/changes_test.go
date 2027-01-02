package attack

import (
	"testing"

	"sqrt/internal/access"
)

func reply(body string) Reply { return Reply{Status: 200, Body: []byte(body)} }

func TestChangedField(t *testing.T) {
	c := access.Check{Path: "/profile", Field: "role"}
	before := reply(`{"name":"Ann","role":"user"}`)
	after := reply(`{"name":"Ann","role":"admin"}`)
	if !changed(before, after, c) {
		t.Error("a changed field was not noticed")
	}
	if changed(before, before, c) {
		t.Error("an unchanged field was called a change")
	}
	// A nested field is found too.
	c2 := access.Check{Path: "/x", Field: "status"}
	if !changed(reply(`{"order":{"status":"open"}}`), reply(`{"order":{"status":"paid"}}`), c2) {
		t.Error("a nested field change was missed")
	}
}

func TestChangedText(t *testing.T) {
	c := access.Check{Path: "/status", Text: "paid"}
	if !changed(reply(`{"status":"empty"}`), reply(`{"status":"paid"}`), c) {
		t.Error("text that appeared was not noticed")
	}
	if changed(reply(`already paid`), reply(`already paid`), c) {
		t.Error("text present before and after is not a change")
	}
	// Allowed tolerates that many extra occurrences (for the race test).
	c.Allowed = 1
	if changed(reply(``), reply(`paid`), c) {
		t.Error("one change within the allowance should not count")
	}
	if !changed(reply(``), reply(`paid paid`), c) {
		t.Error("more than the allowance should count")
	}
}
