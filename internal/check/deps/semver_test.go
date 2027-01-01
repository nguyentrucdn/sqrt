package deps

import "testing"

func TestNewestMatch(t *testing.T) {
	all := []string{"0.2.3", "0.2.9", "0.3.0", "1.0.0", "1.2.0", "1.2.3", "1.2.10", "1.9.0", "2.0.0-beta.2", "2.0.0-beta.10", "2.0.0", "2.5.1", "3.0.0-rc.1", "not-a-version"}
	for _, tt := range []struct{ spec, want string }{
		{"^1.2.3", "1.9.0"}, {"^0.2.3", "0.2.9"}, {"^0.0.3", ""}, {"^1", "1.9.0"}, {"^0", "0.3.0"}, {"^0.2", "0.2.9"},
		{"~1.2", "1.2.10"}, {"~1.2.3", "1.2.10"}, {"~1", "1.9.0"}, {"~> 1.2.3", "1.2.10"},
		{"1.x", "1.9.0"}, {"1.2.x", "1.2.10"}, {"1", "1.9.0"}, {"1.2.*", "1.2.10"}, {"*", "2.5.1"}, {"", "2.5.1"}, {"x", "2.5.1"},
		{">=1 <2", "1.9.0"}, {">= 1.0.0 < 1.9.0", "1.2.10"}, {">1.2.3", "2.5.1"}, {">1", "2.5.1"}, {"<=1.2", "1.2.10"}, {"<1.2", "1.0.0"}, {">9", ""},
		{"1 || 2", "2.5.1"}, {"^0.2.0||^1.0.0", "1.9.0"}, {"1.0.0 - 2.0.0", "2.0.0"}, {"1.0.0 - 1.2", "1.2.10"}, {"1.0.0 - 1", "1.9.0"},
		{"1.2.3", "1.2.3"}, {"=1.2.3", "1.2.3"}, {"v1.2.3", "1.2.3"}, {"1.2.3+build.5", "1.2.3"},
		{"2.0.0-beta.2", "2.0.0-beta.2"}, {">=2.0.0-beta.2 <2.0.0", "2.0.0-beta.10"}, {"^2.0.0-beta.1", "2.5.1"}, {">=2.6.0", ""}, {"^3.0.0-rc.0", "3.0.0-rc.1"},
	} {
		if got, err := newestMatch(tt.spec, all, ""); err != nil || got != tt.want {
			t.Errorf("%q = %q, %v; want %q", tt.spec, got, err, tt.want)
		}
	}
	// npm prefers the version its authors mark as current.
	if got, _ := newestMatch("^1.0.0", all, "1.2.3"); got != "1.2.3" {
		t.Errorf("current version not preferred: %q", got)
	}
	if got, _ := newestMatch("^2.0.0", all, "1.2.3"); got != "2.5.1" {
		t.Errorf("used a current version outside the range: %q", got)
	}
}

func TestUnusualRangesFail(t *testing.T) {
	for _, spec := range []string{"latest", "git+https://x/y.git", "user/repo", "file:../x", "workspace:*", "1.2.3.4", "^^1", "1.2.3 -", ">", "99999999999999999999.0.0", "1.x.3"} {
		if got, err := newestMatch(spec, []string{"1.0.0", "1.2.3"}, ""); err == nil {
			t.Errorf("%q = %q; want an error", spec, got)
		}
	}
}
