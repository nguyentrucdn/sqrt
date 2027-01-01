package place

import "testing"

func TestIsExample(t *testing.T) {
	for p, want := range map[string]bool{
		"test/a.js": true, "src/__tests__/a.js": true, "examples/x/app.py": true, "a/testdata/k.pem": true, "docs/readme.md": true,
		"src/app.test.ts": true, "src/app.spec.js": true, "pkg/db_test.py": true, "pkg/test_db.py": true, "pkg/db_test.go": true, "Tests/A.py": true,
		"src/app.js": false, "src/latest/app.js": false, "contest.py": false, "src/testing-tools.js": false, "attest/a.js": false, "app/documents/a.py": false,
	} {
		if IsExample(p) != want {
			t.Errorf("IsExample(%q) = %v", p, !want)
		}
	}
}
