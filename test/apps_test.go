//go:build apps

package test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sqrt/internal/access"
	"sqrt/internal/guard"
	"sqrt/internal/model"
	"sqrt/internal/probe"
)

type results struct {
	findings []model.Finding
	coverage []model.Coverage
}

func (c *results) AddFinding(f model.Finding)   { c.findings = append(c.findings, f) }
func (c *results) AddCoverage(v model.Coverage) { c.coverage = append(c.coverage, v) }
func (c *results) AddIgnored(int)               {}

// startApp starts a sample app and returns its address. It skips the test if the language
// is not installed.
func startApp(t *testing.T, command []string, env ...string) string {
	t.Helper()
	if _, err := exec.LookPath(command[0]); err != nil {
		t.Skip(command[0] + " is not installed")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_, port, _ := net.SplitHostPort(address)
	l.Close()
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = append(append(os.Environ(), "PORT="+port), env...)
	var messages strings.Builder
	cmd.Stderr = &messages
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { cmd.Process.Kill(); cmd.Wait() })
	t.Cleanup(stop)
	for end := time.Now().Add(50 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			return address
		}
		if time.Now().After(end) {
			stop()
			t.Fatalf("the app did not start: %s", messages.String())
		}
	}
}

// TestAccessOnRealApps starts an app in each language and tests it over the network.
func TestAccessOnRealApps(t *testing.T) {
	m, ok, err := access.Load("testdata/apps/sqrt-access.json")
	if !ok || err != nil {
		t.Fatal(err)
	}
	shop := filepath.Join(t.TempDir(), "shop")
	if out, err := exec.Command("go", "build", "-o", shop, "./testdata/apps/go/main.go").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for name, command := range map[string][]string{
		"go":         {shop},
		"javascript": {"node", "testdata/apps/javascript/app.js"},
		"python":     {"python3", "testdata/apps/python/app.py"},
		"java":       {"java", "testdata/apps/java/App.java"},
		"ruby":       {"ruby", "testdata/apps/ruby/app.rb"},
	} {
		for _, state := range []string{"1", "0"} {
			t.Run(name+" vulnerable="+state, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
				defer cancel()
				address := startApp(t, command, "VULNERABLE="+state)
				client, err := guard.Local("http://" + address)
				if err != nil {
					t.Fatal(err)
				}
				out := &results{}
				err = probe.Run(ctx, probe.Options{Map: m, Client: client, A: probe.Account{Token: "ann"}, B: probe.Account{Token: "ben"}, Admin: probe.Account{Token: "root"}}, out)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, f := range out.findings {
					got = append(got, fmt.Sprintf("%s %s %s", f.Class, strings.SplitN(f.Evidence, ":", 2)[0], f.Confidence))
				}
				slices.Sort(got)
				want := "A1 GET /orders/{id} CONFIRMED|A2 GET /admin/report CONFIRMED|A3 GET /invoices/{id} CONFIRMED"
				if state == "0" {
					want = ""
				}
				if strings.Join(got, "|") != want || !strings.Contains(out.coverage[len(out.coverage)-1].Detail, "tested 4 of 4") {
					t.Errorf("got %v\n%+v", got, out.coverage)
				}
			})
		}
	}
}
