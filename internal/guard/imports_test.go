package guard

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyGuardUsesNetwork(t *testing.T) {
	root := filepath.Join("..", "..")
	checked := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir // samples, never built into the program
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
			strings.HasPrefix(filepath.ToSlash(p), "../../internal/guard/") {
			return nil
		}
		checked++
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			switch strings.Trim(i.Path.Value, `"`) {
			case "net", "net/http", "crypto/tls", "syscall/js":
				t.Errorf("%s imports %s; only internal/guard may use the network", p, i.Path.Value)
			}
		}
		return nil
	})
	if err != nil || checked == 0 {
		t.Fatalf("walk checked %d files, error %v", checked, err)
	}
}
