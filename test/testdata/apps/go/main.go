package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// validJWT is the one good signed token. The vulnerable handlers trust the payload
// without checking the signature; the fixed ones require this exact token.
func validJWT() string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + e([]byte(`{"user":"ann"}`)) + ".good"
}

func payloadIsAnn(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	return err == nil && strings.Contains(string(raw), `"ann"`)
}

type row struct {
	ID    string `json:"id"`
	Owner string `json:"owner"`
	What  string `json:"what"`
}

var (
	bad      = os.Getenv("VULNERABLE") == "1"
	orders   = []row{{"101", "ann", "blue teapot"}, {"102", "ben", "red kettle"}}
	invoices = []row{{"a7f3", "ann", "81.50 euro"}, {"b2c9", "ben", "12.00 euro"}}
)

func user(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func list(rows []row) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		mine := []row{}
		for _, x := range rows {
			if x.Owner == user(r) {
				mine = append(mine, x)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": mine})
	}
}

func show(rows []row, strangers bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user(r) == "" && !strangers {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		for _, x := range rows {
			if x.ID == r.PathValue("id") && (bad || x.Owner == user(r)) {
				json.NewEncoder(w).Encode(x)
				return
			}
		}
		http.NotFound(w, r)
	}
}

func main() {
	http.HandleFunc("GET /orders", list(orders))
	http.HandleFunc("GET /orders/{id}", show(orders, false))
	http.HandleFunc("GET /invoices", list(invoices))
	http.HandleFunc("GET /invoices/{id}", show(invoices, bad))
	http.HandleFunc("GET /admin/report", func(w http.ResponseWriter, r *http.Request) {
		if user(r) != "root" && !(bad && user(r) != "") {
			http.Error(w, "admins only", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"revenue": 93500, "customers": "ann, ben"})
	})
	// --- Injection demonstrations, vulnerable only when VULNERABLE=1. ---
	base := filepath.Join(os.TempDir(), "sqrtshop")
	os.MkdirAll(base, 0o755)
	os.WriteFile(filepath.Join(base, "notes.txt"), []byte("just a note"), 0o644)

	// B1: a search whose term is read as a condition when vulnerable.
	http.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		rows := 0
		if bad {
			// As if the term were concatenated into SQL with AND: an always-true
			// condition keeps the normal result, an always-false one removes it.
			if strings.Contains(q, "'1'='2") || strings.Contains(q, "1=2") {
				rows = 0
			} else {
				rows = 1
			}
		} else if q == "tea" { // a fixed query treats the whole term literally
			rows = 1
		}
		w.Write([]byte(strings.Repeat("<li>a matching result row</li>", rows) + "<p>done</p>"))
	})

	// B4: a message reflected into the page.
	http.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) {
		msg := r.URL.Query().Get("html")
		if !bad {
			msg = strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(msg)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body><div>" + msg + "</div></body></html>"))
	})

	// B6: a file chosen by name.
	http.HandleFunc("GET /file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if !bad && name != "notes.txt" {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})

	// B12: a redirect target taken from the request.
	http.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if !bad && (!strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//")) {
			next = "/home"
		}
		http.Redirect(w, r, next, http.StatusFound)
	})

	// B7: the server fetches a URL from the request.
	http.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if bad {
			if resp, err := http.Get(u); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}
		w.Write([]byte("ok"))
	})

	private := strings.Repeat("your private account details ", 20)
	bearer := func(r *http.Request) string { return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") }

	// A7: a token whose signature the vulnerable app never checks.
	http.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		ok := bearer(r) == validJWT()
		if bad {
			ok = payloadIsAnn(bearer(r))
		}
		if !ok {
			w.WriteHeader(401)
			w.Write([]byte("log in"))
			return
		}
		w.Write([]byte(private))
	})

	// A4: a login check the vulnerable app skips when a rewrite header is present.
	http.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) == validJWT() || (bad && r.Header.Get("X-Original-URL") != "") {
			w.Write([]byte(private))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte("log in"))
	})

	// C2: the vulnerable app shares the answer with any origin, with credentials.
	http.HandleFunc("GET /data", func(w http.ResponseWriter, r *http.Request) {
		if bad {
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			w.Write([]byte("log in"))
			return
		}
		w.Write([]byte(private))
	})

	// C3/C1: sensitive files the vulnerable app leaves reachable.
	http.HandleFunc("GET /.git/config", func(w http.ResponseWriter, r *http.Request) {
		if !bad {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@example.com:shop.git\n"))
	})
	http.HandleFunc("GET /debug/vars", func(w http.ResponseWriter, r *http.Request) {
		if !bad {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"cmdline":["/app/shop"],"memstats":{"Alloc":12345}}`))
	})

	// --- Change demonstrations, sent only with --allow-changes, vulnerable only when
	// VULNERABLE=1. A default scan sends only GET and HEAD, so it never reaches the
	// writing routes below. ---

	// A5: the vulnerable update copies any field sent, including a role the form never
	// offered; the fixed one takes only the name.
	profileRole := "user"
	http.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"name": "Ann", "role": profileRole})
	})
	http.HandleFunc("POST /settings/update", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			return
		}
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		if bad {
			if role, ok := m["role"].(string); ok {
				profileRole = role
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	// A10: paying is meant to need the cart step first. The vulnerable app pays anyway.
	cartReady, paid := false, false
	http.HandleFunc("POST /cart/add", func(w http.ResponseWriter, r *http.Request) {
		cartReady = true
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	http.HandleFunc("POST /checkout/pay", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			return
		}
		if !bad && !cartReady {
			w.WriteHeader(409)
			w.Write([]byte("the cart is empty"))
			return
		}
		paid = true
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	http.HandleFunc("GET /checkout/status", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			return
		}
		status := "empty"
		if paid {
			status = "paid"
		}
		json.NewEncoder(w).Encode(map[string]string{"status": status})
	})

	// H3: the vulnerable app accepts a webhook without checking its signature.
	webhookStatus := "none"
	http.HandleFunc("POST /webhook/pay", func(w http.ResponseWriter, r *http.Request) {
		if !bad && r.Header.Get("X-Signature") != "the-real-secret" {
			w.WriteHeader(401)
			return
		}
		webhookStatus = "received"
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	http.HandleFunc("GET /webhook/status", func(w http.ResponseWriter, r *http.Request) {
		if bearer(r) != validJWT() {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": webhookStatus})
	})

	// A6: the fixed app locks out after a few wrong passwords; the vulnerable one never
	// does. It only ever sees deliberately wrong passwords for user B.
	attempts := 0
	http.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		attempts++
		if !bad && attempts > 3 {
			w.WriteHeader(429)
			w.Write([]byte("too many attempts"))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte("wrong password"))
	})

	http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil)
}
