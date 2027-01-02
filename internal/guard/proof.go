package guard

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrNoProof means that the user has not shown control of a server.
var ErrNoProof = errors.New("no proof found")

// Proof is a file that only someone who controls a server can put there.
type Proof struct {
	File   string `json:"file"`
	Secret string `json:"secret"`
}

// NewProof makes one for a single address.
func NewProof() Proof {
	return Proof{File: strings.ToLower(rand.Text()[:12]), Secret: strings.ToLower(rand.Text() + rand.Text())}
}

// Path is where the file goes. It gives nothing away about the content, so a
// server that repeats the address in its answer does not pass.
func (p Proof) Path() string { return "/.well-known/sqrt-" + p.File + ".txt" }

// Content is what the file holds.
func (p Proof) Content() string { return "sqrt-proof " + p.Secret }

func (p Proof) complete() bool { return len(p.File) >= 12 && len(p.Secret) >= 32 }

const proofAge = 5 * time.Minute

// prove looks for the file, and for the same answer at a made-up neighbour.
func (c *AppClient) prove(ctx context.Context) error {
	look := func(path string) (string, int, error) {
		c.sent++
		r, err := c.do(ctx, "GET", path, nil, nil, 1000)
		return strings.TrimSpace(string(r.Body)), r.Status, err
	}
	got, status, err := look(c.proof.Path())
	switch {
	case errors.Is(err, ErrTooLarge):
		return fmt.Errorf("%w: %s is a whole page, not the proof", ErrNoProof, c.proof.Path())
	case err != nil:
		return err
	case status != 200:
		return fmt.Errorf("%w: %s answered with status %d", ErrNoProof, c.proof.Path(), status)
	case got != c.proof.Content():
		return fmt.Errorf("%w: %s has other content", ErrNoProof, c.proof.Path())
	}
	if got, _, err = look(NewProof().Path()); err != nil && !errors.Is(err, ErrTooLarge) {
		return err
	}
	if strings.Contains(got, c.proof.Secret) {
		return fmt.Errorf("%w: the server gives the proof at every address", ErrNoProof)
	}
	c.proved = time.Now()
	return nil
}
