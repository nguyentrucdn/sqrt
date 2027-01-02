package guard

import (
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// Decoy is an open port on this computer that nobody should reach. The seal proves
// with it that a sealed program cannot connect to other local programs.
type Decoy struct {
	ln   net.Listener
	hits atomic.Int64
}

// OpenDecoy starts a decoy on 127.0.0.1 and a random port. Close it when done.
func OpenDecoy() (*Decoy, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &Decoy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.hits.Add(1)
			c.Close()
		}
	}()
	return d, nil
}

// Port is where the decoy listens.
func (d *Decoy) Port() int { return d.ln.Addr().(*net.TCPAddr).Port }

// Hits counts connections, including those of Reach.
func (d *Decoy) Hits() int { return int(d.hits.Load()) }

// Reach connects to the decoy from this program, and returns when it was counted.
// Connections are counted in order, so earlier ones are counted by then too.
func (d *Decoy) Reach() error {
	c, err := net.DialTimeout("tcp4", d.ln.Addr().String(), 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var e net.Error
	if _, err := c.Read(make([]byte, 1)); errors.As(err, &e) && e.Timeout() {
		return err // never accepted
	}
	return nil
}

// Close stops the decoy.
func (d *Decoy) Close() error { return d.ln.Close() }
