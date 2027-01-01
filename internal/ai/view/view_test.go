package view

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"sqrt/internal/model"
)

func open(t *testing.T, files map[string]string, secrets ...model.Location) *View {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v, err := Open(context.Background(), dir, secrets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

func TestReadNumbersLines(t *testing.T) {
	v := open(t, map[string]string{"a.rb": "one\ntwo\r\nthree\n"})
	r := v.Reader()
	got, err := r.Read("a.rb", 2, 1, 0)
	if err != nil || got != "a.rb has 3 lines\n2: two\n… to read on, start at line 3\n" {
		t.Errorf("%q %v", got, err)
	}
	if got, _ = r.Read("./a.rb", 0, 0, 0); !strings.Contains(got, "1: one\n2: two\n3: three\n") {
		t.Errorf("%q", got)
	}
	if _, err := r.Read("a.rb", 9, 1, 0); err == nil {
		t.Error("there is no line 9")
	}
}

func TestStaysInside(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(outside, []byte("outside"), 0o644)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("inside"), 0o644)
	os.Symlink(outside, filepath.Join(dir, "link.txt"))
	os.Symlink(filepath.Dir(outside), filepath.Join(dir, "folder"))
	syscall.Mkfifo(filepath.Join(dir, "pipe.txt"), 0o644)
	v, err := Open(context.Background(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	r := v.Reader()
	for _, p := range []string{"link.txt", "folder/secret.txt", "pipe.txt", "../secret.txt", outside, "", ".", "/etc/passwd", "a.txt\x00"} {
		if got, err := r.Read(p, 1, 10, 0); err == nil {
			t.Errorf("read %q: %q", p, got)
		}
	}
	if got := r.List("", ""); !strings.Contains(got, "a.txt") || strings.Contains(got, "link") || strings.Contains(got, "pipe") {
		t.Errorf("%s", got)
	}
}

func TestSecretsNeverLeave(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEabcdefghij\nsecondline\n-----END RSA PRIVATE KEY-----\n"
	files := map[string]string{
		"app.js":                "const a = 1\nconst password = \"hunter2hunter2\"\nconst k = 'AKIAABCDEFGHIJKLMNOP'\nfound(\"Zq9\")\nlet t = process.env.TOKEN\n",
		"key.py":                "K = '''" + pem + "'''\nafter = 1\n",
		"conf/app.yml":          "db:\n  password: s3cretvalue\n  host: db\n  url: postgres://bob:s3cretvalue@db/x\n",
		"x.go":                  "h := \"Zm9vYmFyQmF6MTIzNDU2Nzg5MGFiY2RlZmdoaWo9\"\n",
		".env":                  "TOP=s3cretvalue\n",
		".env.example":          "TOP=fill-me-in\n",
		"certs/server.pem":      pem,
		"infra/prod.tfvars":     "x = \"s3cretvalue\"",
		"home/.aws/credentials": "s3cretvalue",
	}
	v := open(t, files, model.Location{File: "app.js", Line: 4})
	r := v.Reader()
	all := r.List("", "")
	for name := range files {
		got, err := r.Read(name, 1, 100, 0)
		all += got + fmt.Sprint(err)
	}
	for _, p := range []string{".", "s3cret", "MII", "hunter", "Zq9"} {
		got, err := r.Search(context.Background(), p, "")
		all += strings.ReplaceAll(got, "\""+p+"\"", "") + fmt.Sprint(err)
	}
	for _, s := range []string{"hunter2hunter2", "AKIAABCDEF", "MIIEabc", "secondline", "s3cretvalue", "Zm9vYmFy", "Zq9"} {
		if strings.Contains(all, s) {
			t.Errorf("%s was shown:\n%s", s, all)
		}
	}
	for _, s := range []string{"const a = 1", "process.env.TOKEN", "after = 1", "host: db", "fill-me-in"} {
		if !strings.Contains(all, s) {
			t.Errorf("%s should be shown", s)
		}
	}
	if _, err := r.Read(".env", 1, 1, 0); err == nil || !strings.Contains(err.Error(), "secrets") {
		t.Errorf("%v", err)
	}
}

func TestHiddenCharactersAreVisible(t *testing.T) {
	v := open(t, map[string]string{"a.md": "hi\u200bthere \u202eabc\x1b[31m\ttab\n"})
	got, _ := v.Reader().Read("a.md", 1, 1, 0)
	if !strings.Contains(got, "1: hi<U+200B>there <U+202E>abc<U+001B>[31m\ttab\n") {
		t.Errorf("%q", got)
	}
}

func TestLimits(t *testing.T) {
	v := open(t, map[string]string{
		"long.js":  "x(" + strings.Repeat("a+", 100000) + ")\nend\n",
		"many.txt": strings.Repeat("line\n", 5000),
		"bin.dat":  "ab\x00cd",
		"huge.txt": strings.Repeat("0123456789abcde\n", 300000),
	})
	r := v.Reader()
	if got, err := r.Read("long.js", 1, 10, 0); err != nil || len(got) > 5000 || !strings.Contains(got, "more characters") || !strings.Contains(got, "2: end") {
		t.Errorf("%d %v", len(got), err)
	}
	if got, _ := r.Read("many.txt", 1, 99999, 0); strings.Count(got, "\n") > maxLines+3 || !strings.Contains(got, "start at line 401") {
		t.Errorf("%d lines", strings.Count(got, "\n"))
	}
	for _, p := range []string{"bin.dat", "huge.txt"} {
		if _, err := r.Read(p, 1, 1, 0); err == nil {
			t.Errorf("read %s", p)
		}
	}
	got, err := r.Search(context.Background(), "line", "")
	if err != nil || strings.Count(got, "many.txt:") != maxMatches || !strings.Contains(got, "more") {
		t.Errorf("%v\n%s", err, got)
	}
	if got, _ := r.Search(context.Background(), "nothing here", ""); !strings.Contains(got, "not searched: bin.dat, huge.txt") {
		t.Errorf("%s", got)
	}
}

func TestSearch(t *testing.T) {
	v := open(t, map[string]string{"src/a.java": "@GetMapping(\"/x\")\nint y;\n", "src/b.kt": "GetMapping\n", "node_modules/z/a.js": "GetMapping"})
	r := v.Reader()
	got, err := r.Search(context.Background(), `@GetMapping\(`, "")
	if err != nil || !strings.Contains(got, `src/a.java:1: @GetMapping("/x")`) || strings.Contains(got, "b.kt") {
		t.Errorf("%q %v", got, err)
	}
	if got, _ = r.Search(context.Background(), "GetMapping", "*.kt"); strings.Contains(got, "a.java") || !strings.Contains(got, "b.kt:1") || strings.Contains(got, "node_modules/") {
		t.Errorf("%q", got)
	}
	// A pattern that is not valid is searched for as plain text.
	if got, err = r.Search(context.Background(), `GetMapping(`, ""); err != nil || !strings.Contains(got, "a.java:1") {
		t.Errorf("%q %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Search(ctx, "x", ""); err == nil {
		t.Error("must stop")
	}
}

func TestSearchIsQuick(t *testing.T) {
	files := map[string]string{}
	for i := range 2000 {
		files[fmt.Sprintf("d%d/f%d.js", i%50, i)] = strings.Repeat("const value = compute(argument, 'text')\n", 200)
	}
	v := open(t, files)
	start := time.Now()
	v.Reader().Search(context.Background(), "(a+)+nothing", "")
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestListIsShort(t *testing.T) {
	files := map[string]string{"README.md": "x"}
	for i := range 900 {
		files[fmt.Sprintf("src/m%d/f%d.go", i%30, i)] = "x"
	}
	r := open(t, files).Reader()
	if got := r.List("", ""); strings.Count(got, "\n") > maxListed+3 || !strings.Contains(got, "src/m3/ (30 files)") || !strings.Contains(got, "README.md") {
		t.Errorf("%s", got)
	}
	if got := r.List("src/m3", ""); strings.Count(got, "src/m3/") != 30 {
		t.Errorf("%s", got)
	}
	if got := r.List("", "f7.go"); !strings.Contains(got, "src/m7/f7.go") || strings.Contains(got, "README") {
		t.Errorf("%s", got)
	}
	if got := r.List("none", ""); !strings.Contains(got, "no files") {
		t.Errorf("%s", got)
	}
}

func TestQuotes(t *testing.T) {
	v := open(t, map[string]string{"a.php": "<?php\n$x = $_GET['id'];\nrun($x);\nelse\nrun($x);\n  last( 1 );\n", "b.php": "never opened\n"})
	r := v.Reader()
	r.Read("a.php", 1, 5, 0)
	for _, tt := range []struct {
		file  string
		line  int
		quote string
		want  int
	}{
		{"a.php", 2, "$x = $_GET['id'];", 2},
		{"./a.php", 2, "  $x  = $_GET['id'];  ", 2},
		{"a.php", 2, "$x = $_GET['id'];\nrun($x);", 2},
		{"a.php", 4, "$_GET['id']", 2}, // the line was wrong, but only one place fits
		{"a.php", 2, "2: $x = $_GET['id'];", 2},
		{"a.php", 5, "run($x);", 5},
		{"a.php", 1, "run($x);", 0},   // two places fit
		{"a.php", 6, "last( 1 );", 0}, // line 6 was not shown
		{"a.php", 2, "$y = $_GET['id'];", 0},
		{"b.php", 1, "never opened", 0},
		{"c.php", 1, "missing", 0},
		{"a.php", 2, "$x", 0}, // too short to prove anything
		{"a.php", 2, "", 0},
	} {
		line, text, err := r.Quote(tt.file, tt.line, tt.quote)
		if line != tt.want || (err == nil) != (tt.want > 0) || tt.want > 0 && text == "" {
			t.Errorf("%v: line %d %q %v", tt, line, text, err)
		}
	}
	r.Search(context.Background(), "never", "")
	if line, _, _ := r.Quote("b.php", 1, "never opened"); line != 1 {
		t.Error("a search result was shown too")
	}
	if line, _, _ := v.Reader().Quote("a.php", 2, "$x = $_GET['id'];"); line != 0 {
		t.Error("another conversation has not seen it")
	}
	if v.Opened() != 2 {
		t.Errorf("%d opened", v.Opened())
	}
}

func TestMoreSecrets(t *testing.T) {
	files := map[string]string{
		"a.cs":            "var a = \"Server=db;User Id=sa;Password=Hunter2Real!;\";\nvar b = \"host=db user=app password=Hunter2Real! x=1\";\n",
		"b.js":            "if (password === 'Hunter2Real!') ok()\nconst pass=\"Hunter2Real!\"\nfetch(\"https://x.org/?api_key=Hunter2Real1\")\nh = \"Basic YWRtaW46SHVudGVyMlJlYWw=\"\n",
		"c.sql":           "CREATE USER app WITH PASSWORD 'Hunter2Real!';\n",
		"d.py":            "password = \"\"\"\nHunter2Real!\n\"\"\"\nafter = 1\nsecret = (\n    'Hunter2Real!'\n)\n",
		"e.yml":           "db:\n  pass: Hunter2Real!\n  password: |\n    Hunter2Real!\n    Hunter2Real!\n  host: visible-host\n  token:\n    Hunter2Real!\n",
		"f.xml":           "<a><password>Hunter2Real!</password><host>visible-host</host></a>\n",
		"g.go":            "x := \"postgres://app:Hunter2/Real!@db/x\"\nk := \"4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318\"\n",
		"h.ts":            "const u = 'http://localhost:3000/path/@scope'\nconst token = process.env.TOKEN\ntype Secret = { password: string, token: string }\n",
		"i.ts":            "const a = process.env.DB_PASSWORD || \"Hunter2Real!\"\nconst b = process.env.API_KEY ?? 'Hunter2Real!'\nconst password: string = \"Hunter2Real!\"\nconst db_password = \"Hunter2;Lq2!vTz\"\nconst passwd = \"Hunter2(d)or\"\n",
		"j.py":            "x = os.getenv('DB_PASSWORD') or 'Hunter2Real!'\nPASSWORDS = ['Hunter2Real!', 'Hunter2Real!']\npassword: str = 'Hunter2Real!'\n",
		"k.rb":            "x = ENV.fetch('DB_PASSWORD') { 'Hunter2Real!' }\n",
		"l.kt":            "val password: String = \"Hunter2Real!\"\n",
		"m.go":            "const Password string = \"Hunter2Real!\"\n",
		".env-production": "A=Hunter2Real!", "env.production": "A=Hunter2Real!", ".my.cnf": "A=Hunter2Real!", "kubeconfig": "A=Hunter2Real!",
		"x/terraform.tfstate.backup": "A=Hunter2Real!", "x/terraform.tfvars.json": "A=Hunter2Real!",
	}
	r := open(t, files).Reader()
	all := ""
	for name := range files {
		got, _ := r.Read(name, 1, 100, 0)
		all += got
	}
	for _, s := range []string{"Hunter2", "YWRtaW46", "4c0883a6", "Real!"} {
		if strings.Contains(all, s) {
			t.Errorf("%s was shown:\n%s", s, all)
		}
	}
	for _, s := range []string{"after = 1", "host: visible-host", "<host>visible-host", "localhost:3000/path/@scope", "process.env.TOKEN", "password: string, token: string", "if (password ==="} {
		if !strings.Contains(all, s) {
			t.Errorf("%s should be shown:\n%s", s, all)
		}
	}
}

func TestCodeCannotHide(t *testing.T) {
	deep := "# token = \"\"\"\nos.system(\n  'evil_six'\n)\n"
	far := strings.Repeat("x=1;", 2000) + "evil_far();"
	r := open(t, map[string]string{
		"a.js": "// -----BEGIN PRIVATE KEY\nevil_one();\nevil_two(1);\n",
		"b.js": "evil_three(); // -----BEGIN PRIVATE KEY-----\n",
		"c.js": "run({ token: \"require('child_process').exec('evil_four')\" })\n",
		"d.js": far + "\n",
		"f.py": deep,
		"e.js": "ok()\revil_five()\r",
	}).Reader()
	all := ""
	for _, n := range []string{"a.js", "b.js", "c.js", "d.js", "e.js", "f.py"} {
		got, _ := r.Read(n, 1, 100, 0)
		all += got
	}
	got, _ := r.Read("d.js", 1, 1, 7900)
	all += got
	for _, s := range []string{"evil_one", "evil_two", "evil_three", "evil_four", "evil_far", "2: evil_five", "evil_six"} {
		if !strings.Contains(all, s) {
			t.Errorf("%s was hidden:\n%.3000s", s, all)
		}
	}
	if got, _ := r.Search(context.Background(), "evil_far", ""); !strings.Contains(got, "d.js:1") || !strings.Contains(got, "evil_far") {
		t.Errorf("%s", got)
	}
}

func TestSearchAnchorsAndMarks(t *testing.T) {
	r := open(t, map[string]string{"a.go": "package a\n\nimport \"os\"\n\nfunc Foo() {}\r\nvar x\u200b = 1\n"}).Reader()
	for _, p := range []string{"^import", "^func Foo", `\{\}$`, "x<U.200B>", "^var"} {
		if got, err := r.Search(context.Background(), p, ""); err != nil || !strings.Contains(got, "a.go:") {
			t.Errorf("%s: %s %v", p, got, err)
		}
	}
}

func TestQuotesShowTheWholeLine(t *testing.T) {
	r := open(t, map[string]string{"a.py": "# never call eval(user_input) here\npassword = 'Hunter2Real'\n"}).Reader()
	r.Read("a.py", 1, 9, 0)
	if _, text, _ := r.Quote("a.py", 1, "eval(user_input)"); text != "# never call eval(user_input) here" {
		t.Errorf("%q", text)
	}
	if _, _, err := r.Quote("a.py", 2, "[hidden]"); err == nil {
		t.Error("our own mark proves nothing")
	}
}
