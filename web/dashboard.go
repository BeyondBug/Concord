// Package web serves the dashboard embedded in the Concord binary.
package web

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
)

//go:embed index.html
var dashboard []byte

var scriptDigest = dashboardScriptDigest()

func dashboardScriptDigest() string {
	_, script, _ := bytes.Cut(dashboard, []byte("<script>"))
	script, _, _ = bytes.Cut(script, []byte("</script>"))
	digest := sha256.Sum256(script)
	return base64.StdEncoding.EncodeToString(digest[:])
}

// Dashboard serves the embedded read-only dashboard.
func Dashboard(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'sha256-"+scriptDigest+"'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(dashboard)
}
