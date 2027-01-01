package secrets

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"sqrt/internal/check/place"
)

// Gitleaks leaves these out without saying so. The first two groups are left out
// here too, and the report says that. Files in the third are searched as copies.
var (
	installed = regexp.MustCompile(`(?i)(^|/)(node_modules|bower_components|site-packages|dist-packages|vendor/(bundle|ruby|github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)|(v?env|virtualenv)/lib(64)?|lib(64)?/python[0-9.]+|python/[0-9.]+/lib(64)?|[a-z0-9_.]+-[0-9.]+\.dist-info)/`)
	noText    = regexp.MustCompile(`(?i)\.(bmp|gif|jpe?g|png|svg|tiff?|eot|[ot]tf|woff2?)$|(^|/)(go\.(mod|sum|work|work\.sum)|vendor/modules\.txt|gradle\.lockfile|deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|Pipfile\.lock|poetry\.lock)$`)
	skipped   = regexp.MustCompile(`(?i)gitleaks\.toml|\.(docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.?dll|pdb|exe|gltf|gem)$|(^|/)(gradlew(\.bat)?|mvnw(\.cmd)?|MavenWrapperDownloader\.java|javascript\.json)$|(^|/)(angular|bootstrap|jquery|plotly|swagger-?ui)[a-z0-9.-]*\.js(\.map)?$|verification-metadata\.xml|Database.refactorlog`)
	// Kinds of file that Gitleaks recognises by their first bytes, although these are also plain text.
	looksBinary = regexp.MustCompile(`^(%PDF|%!PS|PK|Rar!|7z|BZh|MZ|\{\\rtf|!<arch>|[FC]WS|FLV|OTTO|wOF|GIF8|BM|II|MM|ID3|OggS|RIFF|fLaC|#!AMR|8BPS)`)
)

const maxCopy = 50 << 20 // a larger file is named instead

type copies struct {
	dir    string
	names  map[string]string // the original file for each copy
	unread []string
}

// copySkipped copies files that Gitleaks would skip, so that it reads them as text.
func copySkipped(root, dir string) (copies, error) {
	c := copies{dir: dir, names: map[string]string{}}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return c, err
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel := place.Relative(root, p)
		if err != nil {
			c.unread = append(c.unread, rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel == ".git" || installed.MatchString(rel+"/") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || noText.MatchString(rel) {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			c.unread = append(c.unread, rel)
			return nil
		}
		defer f.Close()
		head := make([]byte, 512)
		n, _ := f.Read(head)
		head = head[:n]
		if !skipped.MatchString(rel) && !strings.Contains("/"+rel, "/.git/") && !looksBinary.Match(head) && !hasControl(head) {
			return nil
		}
		if st, err := f.Stat(); err != nil || st.Size() > maxCopy {
			c.unread = append(c.unread, rel)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			c.unread = append(c.unread, rel)
			return nil
		}
		name := fmt.Sprintf("%d.txt", len(c.names))
		c.names[name] = rel
		// The extra first line keeps Gitleaks from recognising a binary format.
		return os.WriteFile(filepath.Join(dir, name), append([]byte("text\n"), toUTF8(b)...), 0o600)
	})
	return c, err
}

func hasControl(b []byte) bool {
	return bytes.ContainsFunc(b, func(r rune) bool { return r < ' ' && !strings.ContainsRune("\t\n\r\f", r) || r == '\uFFFD' })
}

// toUTF8 converts UTF-16 text, which is recognised by its mark or its zero bytes.
func toUTF8(b []byte) []byte {
	var order binary.ByteOrder
	switch head := b[:min(len(b), 64)]; {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	case len(head) >= 8 && zeros(head, 1) > len(head)/3 && zeros(head, 0) == 0:
		order = binary.LittleEndian
	case len(head) >= 8 && zeros(head, 0) > len(head)/3 && zeros(head, 1) == 0:
		order = binary.BigEndian
	default:
		return b
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(u)))
}

// zeros counts zero bytes at even (0) or odd (1) positions.
func zeros(b []byte, from int) (n int) {
	for i := from; i < len(b); i += 2 {
		if b[i] == 0 {
			n++
		}
	}
	return n
}
