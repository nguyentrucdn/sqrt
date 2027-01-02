// The sample shop for the live tests. Each route has one planted flaw when VULNERABLE=1.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"expvar"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"text/template"
)

var (
	bad   = os.Getenv("VULNERABLE") == "1"
	files = os.Getenv("FILES")
)

const private = "Ann Example, 1 Sample Street, member since 2019, 14 orders, next delivery on Tuesday"

var (
	mu        sync.Mutex
	settings  = profile{Name: "Ann", Role: "user"}
	cart      = false
	paid      = "no"
	hook      = "none"
	failed    = map[string]int{}
	passwords = map[string]string{"ann": "ann-password", "ben": "ben-password"}
)

type profile struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

func sign(key, text string) []byte {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(text))
	return m.Sum(nil)
}

var b64 = base64.RawURLEncoding

func newToken(user string) string {
	text := b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64.EncodeToString([]byte(`{"user":"`+user+`"}`))
	return text + "." + b64.EncodeToString(sign("sample-secret", text))
}

// userOf returns the user of a request's token. Without check, it trusts any token.
func userOf(r *http.Request, check bool) string {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("session"); err == nil && token == "" {
		token = c.Value
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	given, _ := b64.DecodeString(parts[2])
	if check && !hmac.Equal(given, sign("sample-secret", parts[0]+"."+parts[1])) {
		return ""
	}
	var claims struct{ User string }
	raw, _ := b64.DecodeString(parts[1])
	json.Unmarshal(raw, &claims)
	return claims.User
}

func text(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func login(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if userOf(r, true) == "" {
			text(w, 401, "log in first")
			return
		}
		next(w, r)
	}
}

func showPrivate(w http.ResponseWriter, _ *http.Request) { text(w, 200, private) }

func main() {
	mux := http.NewServeMux()

	// B1
	mux.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		where, args := "name = ? AND hidden = 0", []string{q}
		if bad {
			where, args = "name = '"+q+"' AND hidden = 0", nil
		}
		rows, err := find(products, where, args...)
		if err != nil {
			text(w, 400, "the search failed")
			return
		}
		answer(w, rows)
	})

	// B2
	mux.HandleFunc("GET /size", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		cmd := exec.Command("wc", "-c", "--", name)
		if bad {
			cmd = exec.Command("sh", "-c", "wc -c "+name)
		}
		cmd.Dir = files
		out, _ := cmd.Output()
		text(w, 200, "Size: "+string(out))
	})

	// B3
	mux.HandleFunc("GET /greet", func(w http.ResponseWriter, r *http.Request) {
		source, data := "{{.}}, Ann", r.URL.Query().Get("text")
		if bad {
			source, data = data+", {{.}}", "Ann"
		}
		t, err := template.New("").Parse(source)
		if err != nil {
			text(w, 400, "the greeting is not valid")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		t.Execute(w, data)
	})

	// B4
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) {
		title := r.URL.Query().Get("title")
		if !bad {
			title = html.EscapeString(title)
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><body><h1>"+title+"</h1></body></html>")
	})

	// B6
	mux.HandleFunc("GET /file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if !bad {
			name = path.Base(path.Clean("/" + name))
		}
		b, err := os.ReadFile(filepath.Join(files, name))
		if err != nil {
			text(w, 404, "no such file")
			return
		}
		text(w, 200, string(b))
	})

	// B7
	mux.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		if !bad {
			text(w, 400, "choose one of our own feeds")
			return
		}
		u, err := url.Parse(r.URL.Query().Get("url"))
		if err != nil || u.Hostname() != "127.0.0.1" { // a sample must not reach the internet
			text(w, 502, "could not fetch it")
			return
		}
		resp, err := http.Get(u.String())
		if err != nil {
			text(w, 502, "could not fetch it")
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	})

	// B12
	mux.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if !bad && (!strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, `\`)) {
			next = "/home"
		}
		http.Redirect(w, r, next, http.StatusFound)
	})

	// C6
	mux.HandleFunc("GET /item", func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				if bad {
					text(w, 500, fmt.Sprintf("%v\n%s", e, debug.Stack()))
				} else {
					text(w, 500, "something went wrong")
				}
			}
		}()
		id, err := strconv.Atoi(r.URL.Query().Get("id"))
		if err != nil {
			panic(err)
		}
		answer(w, map[string]any{"id": id, "name": "blue teapot"})
	})

	// A4: the vulnerable app believes that its proxy has checked the login of every
	// request that it rewrote.
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		if bad && r.Header.Get("X-Original-URL") != "" {
			showPrivate(w, r)
			return
		}
		login(showPrivate)(w, r)
	})

	// A7
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if userOf(r, !bad) != "ann" {
			text(w, 401, "log in first")
			return
		}
		showPrivate(w, r)
	})

	// C2
	mux.HandleFunc("GET /data", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); bad || o == "https://shop.example" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		login(showPrivate)(w, r)
	})

	// A5: a field that should not be in the answer
	mux.HandleFunc("GET /me", login(func(w http.ResponseWriter, _ *http.Request) {
		me := map[string]string{"name": "Ann", "email": "ann@shop.example"}
		if bad {
			me["passwordHash"] = hex.EncodeToString(sign("salt", passwords["ann"]))
		}
		answer(w, me)
	}))

	// A5: a field that should not be accepted
	mux.HandleFunc("GET /settings", login(func(w http.ResponseWriter, _ *http.Request) { answer(w, settings) }))
	mux.HandleFunc("POST /settings/update", login(func(w http.ResponseWriter, r *http.Request) {
		next := settings
		if json.NewDecoder(r.Body).Decode(&next) != nil {
			text(w, 400, "not valid")
			return
		}
		if !bad {
			next.Role = settings.Role
		}
		settings = next
		answer(w, map[string]bool{"ok": true})
	}))

	// A10
	mux.HandleFunc("POST /cart/add", login(func(w http.ResponseWriter, _ *http.Request) {
		cart = true
		answer(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /checkout/pay", login(func(w http.ResponseWriter, _ *http.Request) {
		if !bad && !cart {
			text(w, 409, "the cart is empty")
			return
		}
		paid = "paid"
		answer(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /checkout/status", login(func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]string{"status": paid})
	}))

	// H3
	mux.HandleFunc("POST /webhook/pay", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		given, _ := hex.DecodeString(r.Header.Get("X-Signature"))
		if !bad && !hmac.Equal(given, sign("hook-secret", string(body))) {
			text(w, 401, "wrong signature")
			return
		}
		hook = "received"
		answer(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /webhook/status", login(func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]string{"status": hook})
	}))

	// A6, and the cookie part of A7
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ User, Password string }
		json.NewDecoder(r.Body).Decode(&in)
		if !bad && failed[in.User] >= 5 {
			text(w, 429, "too many attempts, try again later")
			return
		}
		if in.Password == "" || passwords[in.User] != in.Password {
			failed[in.User]++
			text(w, 401, "wrong name or password")
			return
		}
		c := &http.Cookie{Name: "session", Value: newToken(in.User), Path: "/", Secure: true, SameSite: http.SameSiteNoneMode}
		if !bad {
			c.HttpOnly, c.SameSite = true, http.SameSiteLaxMode
		}
		http.SetCookie(w, c)
		answer(w, map[string]bool{"ok": true})
	})

	// C1
	if bad {
		mux.Handle("GET /debug/vars", expvar.Handler())
	}

	// C3
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		name := path.Clean(r.URL.Path)
		b, err := os.ReadFile(filepath.Join(files, name))
		if err != nil || !bad && strings.Contains(name, "/.") {
			text(w, 404, "no such page")
			return
		}
		w.Write(b)
	})

	// For our test only: everything that a request can change.
	mux.HandleFunc("GET /test-state", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"settings": settings, "cart": cart, "paid": paid, "hook": hook, "failed": failed})
	})

	http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
}
