package cli

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		status int
		stdout string
		stderr string
	}{
		{name: "no arguments", stdout: "concord [-h | --help] | concord serve [--listen address] | concord worker | concord audit verify | concord defectdojo sync\n"},
		{name: "help", args: []string{"--help"}, stdout: "concord [-h | --help] | concord serve [--listen address] | concord worker | concord audit verify | concord defectdojo sync\n"},
		{
			name:   "unknown flag",
			args:   []string{"--other"},
			status: 2,
			stdout: "concord [-h | --help] | concord serve [--listen address] | concord worker | concord audit verify | concord defectdojo sync\n",
			stderr: "flag provided but not defined: -other\n",
		},
		{name: "unknown command", args: []string{"other"}, status: 2, stderr: "Unknown command \"other\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if status := Run(t.Context(), tc.args, &stdout, &stderr); status != tc.status {
				t.Fatalf("status = %d, want %d", status, tc.status)
			}
			if stdout.String() != tc.stdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.stdout)
			}
			if stderr.String() != tc.stderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.stderr)
			}
		})
	}
}

func TestServeArguments(t *testing.T) {
	t.Setenv("CONCORD_API_KEY", "")
	t.Setenv("CONCORD_API_KEYS", "")
	t.Setenv("CONCORD_OIDC_ISSUER", "")
	t.Setenv("CONCORD_OIDC_AUDIENCE", "")
	t.Setenv("CONCORD_DATABASE_URL", "")
	cases := []struct {
		args   []string
		status int
		stderr string
	}{
		{[]string{"--help"}, 0, "Usage of concord serve"},
		{[]string{"--unknown"}, 2, "flag provided but not defined"},
		{[]string{"extra"}, 2, "serve accepts flags only"},
		{[]string{"--listen", "bad-address"}, 2, "listen address must include"},
		{[]string{"--listen", "127.0.0.1:0"}, 1, "configure CONCORD_API_KEY"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			status := Run(t.Context(), append([]string{"serve"}, tc.args...), &stdout, &stderr)
			if status != tc.status || !strings.Contains(stderr.String(), tc.stderr) {
				t.Fatalf("status = %d, stderr = %q", status, stderr.String())
			}
		})
	}
}

func TestServeRequiresWebhookSecret(t *testing.T) {
	t.Setenv("CONCORD_API_KEY", rand.Text())
	t.Setenv("CONCORD_API_KEYS", "")
	t.Setenv("CONCORD_OIDC_ISSUER", "")
	t.Setenv("CONCORD_OIDC_AUDIENCE", "")
	for _, secret := range []string{"", " ", "changeme"} {
		t.Setenv("WEBHOOK_SECRET", secret)
		var stdout, stderr bytes.Buffer
		status := Run(t.Context(), []string{"serve", "--listen", "127.0.0.1:0"}, &stdout, &stderr)
		if status != 1 || !strings.Contains(stderr.String(), "WEBHOOK_SECRET is not set") {
			t.Fatalf("secret %q: status = %d, stderr = %q", secret, status, stderr.String())
		}
	}
}

func TestServeRequiresDatabase(t *testing.T) {
	t.Setenv("WEBHOOK_SECRET", rand.Text())
	t.Setenv("CONCORD_API_KEY", rand.Text())
	t.Setenv("CONCORD_API_KEYS", "")
	t.Setenv("CONCORD_OIDC_ISSUER", "")
	t.Setenv("CONCORD_OIDC_AUDIENCE", "")
	t.Setenv("CONCORD_DATABASE_URL", "")
	var stdout, stderr bytes.Buffer
	status := Run(t.Context(), []string{"serve", "--listen", "127.0.0.1:0"}, &stdout, &stderr)
	if status != 1 || !strings.Contains(stderr.String(), "PostgreSQL connection string is required") {
		t.Fatalf("status = %d, stderr = %q", status, stderr.String())
	}
}
