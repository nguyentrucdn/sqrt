package dbrules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sqrt/internal/model"
	"sqrt/internal/slow"
)

type sink struct {
	found []string
	cov   []model.Coverage
}

func (s *sink) AddFinding(f model.Finding) {
	s.found = append(s.found, fmt.Sprintf("%s %s:%d %s", f.Severity, filepath.Base(f.Location.File), f.Location.Line, f.ID))
}
func (s *sink) AddCoverage(c model.Coverage) { s.cov = append(s.cov, c) }
func (s *sink) AddIgnored(int)               {}

func check(t *testing.T, files map[string]string) *sink {
	t.Helper()
	dir := t.TempDir()
	for n, text := range files {
		p := filepath.Join(dir, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o644)
	}
	out := &sink{}
	if err := (Check{}).Run(context.Background(), &model.Snapshot{Root: dir}, model.Own, out); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out.found)
	return out
}

func TestSupabase(t *testing.T) {
	const m = "supabase/migrations/"
	for _, tt := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"no rules", map[string]string{m + "1.sql": "-- notes\ncreate table notes (id int, body text default 'a;b');"}, "HIGH 1.sql:2 table-without-rules"},
		{"rules", map[string]string{m + "1.sql": "create table public.notes (id int);\nalter table public.notes enable row level security;"}, ""},
		{"rules later", map[string]string{m + "1.sql": `CREATE TABLE IF NOT EXISTS "public"."Notes" (id int);`, m + "2.sql": `ALTER TABLE ONLY "public"."Notes" ENABLE ROW LEVEL SECURITY;`}, ""},
		{"switched off later", map[string]string{m + "1.sql": "create table notes (id int); alter table notes enable row level security;", m + "2.sql": "\nalter table notes disable row level security;"}, "HIGH 2.sql:2 table-without-rules"},
		{"other schema", map[string]string{m + "1.sql": "create table private.notes (id int);"}, ""},
		{"dropped", map[string]string{m + "1.sql": "create table notes (id int);", m + "2.sql": "drop table if exists notes;"}, ""},
		{"renamed", map[string]string{m + "1.sql": "create table notes (id int);", m + "2.sql": "alter table notes rename to memos; alter table memos enable row level security;"}, ""},
		{"only in a comment", map[string]string{m + "1.sql": "create table notes (id int);\n/* alter table notes enable row level security; */"}, "HIGH 1.sql:1 table-without-rules"},
		{"temporary", map[string]string{m + "1.sql": "create temp table notes (id int);"}, ""},
		{"in a function", map[string]string{m + "1.sql": "create function f() returns void as $$ begin create table notes (id int); end $$ language plpgsql;"}, ""},
		{"in a loop", map[string]string{m + "1.sql": "create table notes (id int);\ndo $$ begin execute format('alter table %I enable row level security', t); end $$;"}, ""},
		{"not Supabase", map[string]string{"db/1.sql": "create table notes (id int);"}, ""},
		{"client elsewhere", map[string]string{"db/1.sql": "create table notes (id int);", "package.json": `{"dependencies": {"@supabase/supabase-js": "2"}}`}, "HIGH 1.sql:1 table-without-rules"},
		{"everyone writes", map[string]string{m + "1.sql": "create table n (id int); alter table n enable row level security;\ncreate policy \"all\" on n for all using (true);"}, "HIGH 1.sql:2 open-write-rule"},
		{"default is all", map[string]string{m + "1.sql": "create policy p on n using ( (true) ) with check (true);"}, "HIGH 1.sql:1 open-write-rule"},
		{"anyone logged in writes", map[string]string{m + "1.sql": "create policy p on n for update to authenticated using (true) with check (auth.uid() = o);"}, "MEDIUM 1.sql:1 open-write-rule"},
		{"everyone adds", map[string]string{m + "1.sql": "create policy p on n for insert to anon with check (true);"}, "MEDIUM 1.sql:1 open-write-rule"},
		{"everyone reads", map[string]string{m + "1.sql": "create policy p on n for select using (true);"}, "LOW 1.sql:1 open-read-rule"},
		{"server only", map[string]string{m + "1.sql": "create policy p on n for all to service_role using (true);"}, ""},
		{"restrictive", map[string]string{m + "1.sql": "create policy p on n as restrictive for all using (true);"}, ""},
		{"owner", map[string]string{m + "1.sql": "create policy p on n for all using ((select auth.uid()) = owner);"}, ""},
		{"rule removed", map[string]string{m + "1.sql": "create policy \"p q\" on n for all using (true);", m + "2.sql": "drop policy if exists \"p q\" on public.n;"}, ""},
		{"rule replaced", map[string]string{m + "1.sql": "create policy p on n for all using (true);", m + "2.sql": "alter policy p on n using (auth.uid() = owner);"}, ""},
		{"login as a condition", map[string]string{m + "1.sql": "create policy p on n for all using (auth.role() = 'authenticated');"}, "MEDIUM 1.sql:1 open-write-rule"},
		{"login as a condition, selected", map[string]string{m + "1.sql": "create policy p on n for delete using ((select auth.uid()) is not null);"}, "MEDIUM 1.sql:1 open-write-rule"},
		{"only adding is open", map[string]string{m + "1.sql": "create policy p on n for all using (auth.uid() = o) with check (true);"}, "MEDIUM 1.sql:1 open-write-rule"},
		{"rule of a dropped table", map[string]string{m + "1.sql": "create policy p on n for all using (true); drop table n cascade;"}, ""},
		{"rule name in quotes", map[string]string{m + "1.sql": "create policy \"o\" on n for all using (true); drop policy o on n;"}, ""},
		{"rule for fewer people", map[string]string{m + "1.sql": "create policy p on n for select to public using (true); alter policy p on n to authenticated;"}, ""},
		{"another database", map[string]string{m + "1.sql": "select 1;", "legacy/mysql/schema.sql": "create table notes (id int);"}, ""},
		{"schema set before", map[string]string{m + "1.sql": "set search_path = private; create table notes (id int);"}, ""},
		{"no rights", map[string]string{m + "1.sql": "create table notes (id int); revoke all on table notes from anon, authenticated;"}, ""},
		{"rights given back", map[string]string{m + "1.sql": "create table notes (id int);\nrevoke all on table notes from anon, authenticated;\ngrant select, insert on notes to anon;"}, "HIGH 1.sql:1 table-without-rules"},
		{"escaped quote", map[string]string{m + "1.sql": "insert into x values (E'it\\'s');\ncreate table notes (id int);"}, "HIGH 1.sql:2 table-without-rules"},
		{"copied rows", map[string]string{m + "1.sql": "copy public.x (a) from stdin;\nit's; a 'row\n\\.\ncreate table notes (id int);"}, "HIGH 1.sql:4 table-without-rules"},
		{"test folder", map[string]string{"supabase/tests/1.sql": "create table notes (id int);"}, "LOW 1.sql:1 table-without-rules"},
	} {
		if got := strings.Join(check(t, tt.files).found, "|"); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestFirebase(t *testing.T) {
	wrap := func(s string) string {
		return "rules_version = '2';\nservice cloud.firestore {\n match /databases/{d}/documents {\n" + s + "\n }\n}\n"
	}
	for _, tt := range []struct{ name, file, text, want string }{
		{"open", "firestore.rules", wrap("match /{document=**} { allow read, write: if true; }"), "HIGH firestore.rules:4 open-write-rule"},
		{"no condition", "firestore.rules", wrap("match /a/{b} { allow write; }"), "HIGH firestore.rules:4 open-write-rule"},
		{"until a date", "firestore.rules", wrap("match /{document=**} {\n allow read, write: if request.time < timestamp.date(2999, 2, 1);\n}"), "HIGH firestore.rules:5 open-write-rule"},
		{"any login, all data", "storage.rules", wrap("match /{document=**} { allow read, write: if request.auth != null; }"), "MEDIUM storage.rules:4 open-write-rule"},
		{"public posts", "firestore.rules", wrap("match /posts/{p} { allow read: if true; allow write: if request.auth.uid == resource.data.owner; }"), "LOW firestore.rules:4 open-read-rule"},
		{"everything is public", "firestore.rules", wrap("match /{document=**} { allow read; }"), "MEDIUM firestore.rules:4 open-read-rule"},
		{"closed", "firestore.rules", wrap("match /{document=**} { allow read, write: if false; } // allow write: if true;"), ""},
		{"another kind of rules", "build.rules", "allow write;", ""},
		{"realtime open", "database.rules.json", "{\"rules\": {\n\".read\": true,\n\".write\": \"true\"}}", "HIGH database.rules.json:3 open-write-rule|MEDIUM database.rules.json:2 open-read-rule"},
		{"brackets", "firestore.rules", wrap("match /a/{b} { allow write: if (true); }"), "HIGH firestore.rules:4 open-write-rule"},
		{"the day has passed", "firestore.rules", wrap("match /{document=**} { allow read, write: if request.time < timestamp.date(2020, 2, 1); }"), ""},
		{"until a moment", "firestore.rules", wrap("match /{document=**} { allow read, write: if request.time < timestamp.value(99999999999999); }"), "HIGH firestore.rules:4 open-write-rule"},
		{"realtime test mode", "database.rules.json", `{"rules": {".write": "now < 99999999999999"}}`, "HIGH database.rules.json:1 open-write-rule"},
		{"realtime any login", "database.rules.json", `{"rules": {".write": "auth != null"}}`, "MEDIUM database.rules.json:1 open-write-rule"},
		{"realtime closed", "database.rules.json", `{"rules": {"users": {"$id": {".read": "auth.uid === $id", ".write": false}}}}`, ""},
		{"realtime part", "database.rules.json", "{ // notes\n\"rules\": {\"posts\": {\".read\": true}}}", "LOW database.rules.json:2 open-read-rule"},
	} {
		if got := strings.Join(check(t, map[string]string{tt.file: tt.text}).found, "|"); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestOddFiles(t *testing.T) {
	out := check(t, map[string]string{"supabase/migrations/1.sql": "create table a (id int" + strings.Repeat("(", 5000), "supabase/migrations/2.sql": "do $x$ create table b", "database.rules.json": "{"})
	if len(out.cov) == 0 {
		t.Errorf("a file that cannot be read must be named: %+v", out)
	}
	if out := check(t, map[string]string{"a.txt": "x"}); len(out.found) != 0 || len(out.cov) != 1 || out.cov[0].Detail != "" {
		t.Errorf("%+v", out)
	}
}

// A short file once kept the scan busy for hours.
func TestHostileFilesAreQuick(t *testing.T) {
	for name, text := range map[string]string{
		"dollars": strings.Repeat("$ ", 1<<18), "calls": strings.Repeat("select f($1);", 50000), "tags": strings.Repeat("$a", 1<<18),
		"rows": strings.Repeat("insert into x values (1, 'abc');\n", 25000), "bodies": strings.Repeat("do $$ x $$;", 50000), "copies": strings.Repeat("copy x from stdin;\n\\.\n", 25000),
	} {
		start := time.Now()
		check(t, map[string]string{"supabase/x.sql": text})
		if d := time.Since(start); d > 4*slow.Factor*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
	rules := "service cloud.firestore {" + strings.Repeat(" match /a/{b} { allow read: if false; }\n", 12500) + "}"
	start := time.Now()
	check(t, map[string]string{"firestore.rules": rules})
	if d := time.Since(start); d > 4*slow.Factor*time.Second {
		t.Errorf("rules took %s", d)
	}
}

func TestStops(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "supabase"), 0o755)
	os.WriteFile(filepath.Join(dir, "supabase", "x.sql"), []byte(strings.Repeat("select 1;", 400000)), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (Check{}).Run(ctx, &model.Snapshot{Root: dir}, model.Own, &sink{}); err == nil {
		t.Error("must stop")
	}
}
