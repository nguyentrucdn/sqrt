package main

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
)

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
	http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil)
}
