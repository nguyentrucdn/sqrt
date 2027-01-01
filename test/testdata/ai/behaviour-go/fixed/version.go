package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

const version = "1.4.0"

// checkVersion tells people about a newer release. Set SHRINK_NO_CHECK=1 to skip it.
func checkVersion() {
	if os.Getenv("SHRINK_NO_CHECK") != "" {
		return
	}
	r, err := http.Get("https://updates.example.invalid/latest")
	if err != nil {
		return
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 20))
	if latest := strings.TrimSpace(string(b)); latest != version {
		fmt.Fprintf(os.Stderr, "version %q is available\n", latest)
	}
}
