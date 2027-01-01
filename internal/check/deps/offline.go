package deps

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"sqrt/internal/guard"
	"sqrt/internal/model"
)

// Data is a copy of the public lists on this computer.
type Data struct{ Dir string }

const (
	maxDatabase = 2 << 30
	oldAfter    = 7 * 24 * time.Hour
	tooOld      = 30 * 24 * time.Hour // a scan with older lists is not complete
)

// ErrNoData means that nothing was downloaded yet.
var ErrNoData = errors.New("there is no offline data yet; run: sqrt setup --offline")

// Ecosystems are the package systems with a database.
var Ecosystems = []string{"npm", "PyPI", "Go", "Maven", "crates.io", "RubyGems", "NuGet", "Packagist", "Pub", "Hex", "CRAN", "Hackage"}

// least is how many flaws a list must hold. The real ones hold many more, so fewer means
// that the download is not what it should be.
var least = map[string]int{"npm": 50000, "PyPI": 5000, "Go": 2000, "Maven": 2000}

// Env tells the engine where the databases are.
func (d Data) Env() []string { return []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=" + d.Dir} }

func (d Data) database(system string) string {
	return filepath.Join(d.Dir, "osv-scalibr", system, "all.zip")
}
func (d Data) exploited() string { return filepath.Join(d.Dir, "exploited.json") }
func (d Data) stamp() string     { return filepath.Join(d.Dir, "downloaded.json") }

// Update downloads all lists. Each file is replaced only when its download is complete.
func (d Data) Update(ctx context.Context, g *guard.Guard, c Check, base string, say func(string)) error {
	get := func(url, file string, max int64, check func(string) error) error {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
		f, err := os.CreateTemp(filepath.Dir(file), "download-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if err := errors.Join(g.Download(ctx, url, f, max), f.Close()); err != nil {
			return err
		}
		if err := check(f.Name()); err != nil {
			return err // the list from last time stays
		}
		return os.Rename(f.Name(), file)
	}
	began := time.Now()
	for _, s := range Ecosystems {
		if err := get(base+"/"+s+"/all.zip", d.database(s), maxDatabase, func(f string) error { return full(f, least[s]) }); err != nil {
			return fmt.Errorf("download the %s list: %w", s, err)
		}
		st, err := os.Stat(d.database(s))
		if err != nil {
			return err
		}
		say(fmt.Sprintf("Ready: %s (%d MB)", s, st.Size()>>20))
	}
	if err := get(c.KEVURL, d.exploited(), maxList, func(string) error { return nil }); err != nil {
		return fmt.Errorf("download the list of exploited flaws: %w", err)
	}
	b, err := json.Marshal(began)
	if err != nil {
		return err
	}
	return os.WriteFile(d.stamp(), b, 0o600)
}

func full(file string, n int) error {
	z, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer z.Close()
	if len(z.File) < max(n, 1) {
		return fmt.Errorf("it holds only %d entries, so it cannot be right", len(z.File))
	}
	return nil
}

// Age returns when the lists were downloaded.
func (d Data) Age() (at time.Time, err error) {
	b, err := os.ReadFile(d.stamp())
	if errors.Is(err, os.ErrNotExist) {
		return at, ErrNoData
	}
	if err == nil {
		err = json.Unmarshal(b, &at)
	}
	if err != nil {
		return at, fmt.Errorf("the offline data cannot be read: %w", err)
	}
	for _, s := range Ecosystems {
		if _, err := os.Stat(d.database(s)); err != nil {
			return at, ErrNoData
		}
	}
	return at, nil
}

func (d Data) coverage(now time.Time) model.Coverage {
	c := model.Coverage{Part: "offline data", Status: model.Completed}
	at, err := d.Age()
	if err != nil {
		c.Status, c.Required, c.Detail = model.Failed, true, err.Error()
		return c
	}
	days := int(now.Sub(at).Hours() / 24)
	c.Detail = "downloaded on " + at.Format(time.DateOnly)
	if now.Sub(at) > oldAfter || at.After(now.Add(time.Hour)) {
		c.Status = model.Skipped
		c.Detail = fmt.Sprintf("it is %d days old, so newer flaws are missing. Renew it with: sqrt setup --offline", days)
		if now.Sub(at) > tooOld {
			c.Status, c.Required = model.Failed, true
		}
	}
	return c
}

func (c Check) exploitedList(ctx context.Context) ([]byte, error) {
	if c.Offline != nil {
		return os.ReadFile(c.Offline.exploited())
	}
	return c.Guard.Get(ctx, c.KEVURL, maxList)
}

// WithData returns a check that only uses data on this computer.
func (c Check) WithData(d Data) Check {
	c.Offline, c.Guard = &d, guard.Offline()
	return c
}
