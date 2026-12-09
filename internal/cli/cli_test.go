package cli

import (
	"bytes"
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
		{name: "no arguments", stdout: "concord [-h | --help]\n"},
		{name: "help", args: []string{"--help"}, stdout: "concord [-h | --help]\n"},
		{
			name:   "unknown flag",
			args:   []string{"--other"},
			status: 2,
			stdout: "concord [-h | --help]\n",
			stderr: "flag provided but not defined: -other\n",
		},
		{name: "unknown command", args: []string{"other"}, status: 2, stderr: "Unknown command \"other\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if status := Run(tc.args, &stdout, &stderr); status != tc.status {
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
