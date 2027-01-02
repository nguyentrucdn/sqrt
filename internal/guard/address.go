package guard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Address is the scheme, name and port of an app under test.
type Address struct {
	URL   string // always with a port
	Name  string
	Local bool // on this computer
}

var (
	hostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)
	// Some systems read names such as 2130706433 or 0x7f.1 as numbers.
	numeric = regexp.MustCompile(`(^|\.)(0x[0-9a-f]*|[0-9]+)$`)
)

// ParseAddress reads an address such as https://staging.example.com.
func ParseAddress(s string) (Address, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return Address{}, errors.New("the address must look like http://localhost:3000 or https://staging.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return Address{}, errors.New("give only the address, such as http://localhost:3000, without a path, name or password")
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return Address{}, errors.New("the port is missing")
		}
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return Address{}, fmt.Errorf("%q is not a port", port)
	}
	name := strings.ToLower(u.Hostname())
	ip, err := netip.ParseAddr(name)
	if err != nil && (!hostName.MatchString(name) || numeric.MatchString(name)) || ip.Zone() != "" {
		return Address{}, fmt.Errorf("%q is not a name this tool can use. Write names with other letters in their xn-- form", name)
	}
	return Address{
		URL:  u.Scheme + "://" + net.JoinHostPort(name, port),
		Name: name,
		// Browsers and systems send names below localhost to this computer. It is checked again when connecting.
		Local: name == "localhost" || strings.HasSuffix(name, ".localhost") || err == nil && ip.Unmap().IsLoopback(),
	}, nil
}

// Ranges that no test server uses, or that carry another address inside.
var neverServer = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
	// Cloud services that hand out keys or settings to the machines inside.
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

// checkServerIP allows public and private addresses of other computers.
func checkServerIP(a netip.Addr) error {
	a = a.Unmap()
	blocked := !a.IsGlobalUnicast() // also this computer, link-local and multicast
	for _, p := range neverServer {
		blocked = blocked || p.Contains(a)
	}
	if blocked {
		return fmt.Errorf("%w: %s cannot be a test server", ErrBlocked, a)
	}
	return nil
}

var sharedRange = netip.MustParsePrefix("100.64.0.0/10") // used by private networks such as Tailscale

func private(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || sharedRange.Contains(a)
}
