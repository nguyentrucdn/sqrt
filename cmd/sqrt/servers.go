package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"sqrt/internal/guard"
)

// serverSettings is saved on this computer.
type serverSettings struct {
	Proofs   map[string]guard.Proof `json:"proofs,omitempty"`    // by address
	TestData []string               `json:"test_data,omitempty"` // addresses on this computer that hold only test data
}

func (a app) loadServers() (s serverSettings, err error) {
	s.Proofs = map[string]guard.Proof{}
	b, err := os.ReadFile(a.servers)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if s.Proofs == nil {
		s.Proofs = map[string]guard.Proof{}
	}
	if err != nil {
		return s, fmt.Errorf("the settings in %s cannot be read: %w", a.servers, err)
	}
	return s, nil
}

func (a app) saveServers(s serverSettings) error { return saveSettings(a.servers, s) }

// saveSettings replaces a file that only this user may read.
func saveSettings(file string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := file + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// changesWarning is the second question, asked for every run with --allow-changes.
const changesWarning = `With --allow-changes, sqrt also sends requests that CHANGE data on this app:
  - changes stay, because sqrt does not undo them
  - the last step of each flow in the map is really sent, such as a payment or an order
  - each write with a body and a result is sent twice: as it is, then with an extra field
  - user A may gain extra rights, such as an admin role
  - forged webhooks are sent, and the app may act on them
  - user B may be locked out, after up to 6 wrong passwords
Continue? Type yes: `

// reach returns the way to an app, once the user has shown that it is theirs to test
// and said that it holds no real data.
func (a app) reach(ctx context.Context, at guard.Address, o options, w io.Writer) (c *guard.AppClient, err error) {
	if o.confirm != "" && !strings.EqualFold(o.confirm, at.Name) {
		return nil, usageError(fmt.Sprintf("--confirm-test-server says %q, but the address is %q", o.confirm, at.Name))
	}
	if at.Local {
		c, err = guard.Local(at.URL)
	} else {
		c, err = a.proved(ctx, at, w)
	}
	if err != nil {
		return nil, err
	}
	if c.Plain() {
		fmt.Fprintln(w, "Warning: this address uses http, so others on the same network can read the test passwords.")
	}
	if o.confirm != "" {
		return c, nil
	}
	set, err := a.loadServers()
	if err != nil {
		return nil, err
	}
	known := at.Local && slices.Contains(set.TestData, at.URL)
	if (!known || o.writes || o.changes) && !a.talks {
		return nil, usageError("say that this app holds only test data, with --confirm-test-server " + at.Name)
	}
	switch {
	case known:
	case at.Local:
		yes, err := a.ask(ctx, w, fmt.Sprintf("An app on this computer can still use a live database, or pass requests on to another server.\nDoes the app at %s use ONLY test data? Type yes: ", short(at)))
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, errors.New("not tested. Start the app with a test database first")
		}
		set.TestData = append(set.TestData, at.URL)
		if err := a.saveServers(set); err != nil {
			return nil, err
		}
	default:
		about := "The test only opens pages, but an app can change data when a page is opened."
		if o.writes || o.changes {
			about = "You allowed changes, so this test will also send requests that change data."
		}
		name, err := a.line(ctx, w, fmt.Sprintf("Proof found. "+about+"\nIs %s a TEST server, with no real customers? Type its name to continue: ", at.Name))
		if err != nil {
			return nil, err
		}
		if name != at.Name {
			return nil, errors.New("not tested, because the name does not match")
		}
	}
	if o.writes {
		yes, err := a.ask(ctx, w, "With --allow-writes, user B will also try to CHANGE user A's data. Continue? Type yes: ")
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, errors.New("not tested. Leave out --allow-writes to only open pages")
		}
	}
	if o.changes {
		yes, err := a.ask(ctx, w, changesWarning)
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, errors.New("not tested. Leave out --allow-changes to only open pages")
		}
	}
	return c, nil
}

// proved finds the user's proof on a server, or says how to put it there.
func (a app) proved(ctx context.Context, at guard.Address, w io.Writer) (*guard.AppClient, error) {
	set, err := a.loadServers()
	if err != nil {
		return nil, err
	}
	p, ok := set.Proofs[at.URL]
	c, err := a.server(ctx, at.URL, p) // without a proof, this sends nothing
	if err == nil || !errors.Is(err, guard.ErrNoProof) {
		return c, err
	}
	if ok {
		howToProve(w, at, p)
		return nil, fmt.Errorf("%s was not tested: %w", at.Name, err)
	}
	p = guard.NewProof()
	set.Proofs[at.URL] = p
	if err := a.saveServers(set); err != nil {
		return nil, err
	}
	howToProve(w, at, p)
	return nil, fmt.Errorf("%s is not tested yet, because it has no proof", at.Name)
}

func howToProve(w io.Writer, at guard.Address, p guard.Proof) {
	fmt.Fprintf(w, "To prove you control this server, put a file on it:\n  address:  %s%s\n  content:  %s\nThen run the same command again. Test only servers that are yours, and check that your hosting company allows it.\n",
		short(at), p.Path(), p.Content())
}

// short leaves out a port that everyone expects.
func short(at guard.Address) string {
	if s, ok := strings.CutSuffix(at.URL, ":443"); ok && strings.HasPrefix(s, "https:") {
		return s
	}
	if s, ok := strings.CutSuffix(at.URL, ":80"); ok && strings.HasPrefix(s, "http:") {
		return s
	}
	return at.URL
}
