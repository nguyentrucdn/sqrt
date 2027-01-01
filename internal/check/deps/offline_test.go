package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

func TestOfflineData(t *testing.T) {
	broken := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken != "" && strings.Contains(r.URL.Path, broken) {
			w.WriteHeader(500)
			return
		}
		w.Write([]byte("list of " + r.URL.Path))
	}))
	defer s.Close()
	g := guard.NewForTest(strings.TrimPrefix(s.URL, "http://"))
	d := Data{Dir: t.TempDir()}
	c := Check{KEVURL: s.URL + "/kev"}
	if got := d.coverage(time.Now()); got.Status != model.Failed || !got.Required || !strings.Contains(got.Detail, "sqrt setup --offline") {
		t.Errorf("%+v", got)
	}
	broken = "NuGet"
	if err := d.Update(context.Background(), g, c, s.URL, func(string) {}); err == nil {
		t.Error("half a download is not a success")
	}
	if _, err := d.Age(); err == nil {
		t.Error("half a download counts as data")
	}
	broken = ""
	if err := d.Update(context.Background(), g, c, s.URL, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(d.database("npm")); string(b) != "list of /npm/all.zip" {
		t.Errorf("%s", b)
	}
	if got := d.coverage(time.Now()); got.Status != model.Completed {
		t.Errorf("%+v", got)
	}
	if got := d.coverage(time.Now().Add(20 * 24 * time.Hour)); got.Status != model.Skipped || !strings.Contains(got.Detail, "20 days old") {
		t.Errorf("%+v", got)
	}
	if b, err := c.WithData(d).exploitedList(context.Background()); err != nil || string(b) != "list of /kev" {
		t.Errorf("%s %v", b, err)
	}
	// Nothing in this check can reach a service now.
	if _, err := c.WithData(d).Guard.Get(context.Background(), "https://api.deps.dev/", 10); err == nil {
		t.Error("the network was used")
	}
}
