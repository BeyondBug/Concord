package cli

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditVerify(t *testing.T) {
	key, token := rand.Text(), rand.Text()
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		token   bool
		exit    int
		wantOut string
		wantErr string
	}{
		{"intact", 200, `{"valid":true,"checked":2}`, false, 0, "{\"valid\":true,\"checked\":2}\n", ""},
		{"changed", 200, `{"valid":false,"checked":2,"first_bad_entry":0}`, true, 1, "{\"valid\":false,\"checked\":2,\"first_bad_entry\":0}\n", ""},
		{"forbidden", 403, `{"detail":"Insufficient role"}`, false, 1, "", "HTTP 403"},
		{"invalid response", 200, `{"checked":2}`, false, 1, "", "invalid audit verification response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/audit/verify" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				if tc.token {
					if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-API-Key") != "" {
						t.Error("expected a bearer credential only")
					}
				} else if r.Header.Get("X-API-Key") != key || r.Header.Get("Authorization") != "" {
					t.Error("expected a machine credential only")
				}
				w.WriteHeader(tc.status)
				fmt.Fprintln(w, tc.body)
			}))
			defer server.Close()
			t.Setenv("CONCORD_API_URL", server.URL)
			t.Setenv("CONCORD_API_KEY", key)
			t.Setenv("CONCORD_API_TOKEN", "")
			if tc.token {
				t.Setenv("CONCORD_API_TOKEN", token)
			}
			var stdout, stderr bytes.Buffer
			exit := Run(t.Context(), []string{"audit", "verify"}, &stdout, &stderr)
			if exit != tc.exit || stdout.String() != tc.wantOut || !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestAuditVerifyRejectsInvalidBaseURL(t *testing.T) {
	t.Setenv("CONCORD_API_URL", "ftp://example.invalid")
	var stdout, stderr bytes.Buffer
	exit := Run(t.Context(), []string{"audit", "verify"}, &stdout, &stderr)
	if exit != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "CONCORD_API_URL") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", exit, stdout.String(), stderr.String())
	}
}
