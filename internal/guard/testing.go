package guard

import (
	"context"
	"crypto/x509"
	"net/netip"
	"testing"
)

func onlyInTests() {
	if !testing.Testing() {
		panic("a guard for tests was used outside a test")
	}
}

// NewForTest returns a guard that allows only the given host:port values,
// over http and on this computer. It panics outside a test.
func NewForTest(hosts ...string) *Guard {
	onlyInTests()
	return newGuard(true, hosts)
}

// QuickForTest removes the pause between requests.
func QuickForTest(c *AppClient) *AppClient {
	onlyInTests()
	c.limits.every = 0
	return c
}

func testNetwork(names map[string]string, trusted *x509.Certificate) network {
	onlyInTests()
	roots := x509.NewCertPool()
	if trusted != nil {
		roots.AddCert(trusted)
	}
	return network{roots: roots, check: func(netip.Addr) error { return nil }, lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
		a, err := netip.ParseAddr(names[name])
		return []netip.Addr{a}, err
	}}
}

// ServerForTest works like Server, but finds names in a list, and may reach this computer.
func ServerForTest(names map[string]string, trusted *x509.Certificate) func(context.Context, string, Proof) (*AppClient, error) {
	n := testNetwork(names, trusted)
	return func(ctx context.Context, address string, p Proof) (*AppClient, error) {
		c, err := server(ctx, address, p, n)
		if err != nil {
			return nil, err
		}
		return QuickForTest(c), nil
	}
}
