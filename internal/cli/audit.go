package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func audit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "verify" {
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Fprintln(stdout, "concord audit verify")
			return 0
		}
		fmt.Fprintln(stderr, "Usage: concord audit verify")
		return 2
	}

	base := strings.TrimSpace(os.Getenv("CONCORD_API_URL"))
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	location, err := url.Parse(base)
	if err != nil || (location.Scheme != "http" && location.Scheme != "https") ||
		location.Hostname() == "" || location.User != nil || location.Fragment != "" ||
		location.RawQuery != "" || location.ForceQuery {
		fmt.Fprintln(stderr, "CONCORD_API_URL must be an HTTP or HTTPS base URL")
		return 1
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/audit/verify", nil)
	if err != nil {
		fmt.Fprintln(stderr, "could not create the audit verification request")
		return 1
	}
	if token := strings.TrimSpace(os.Getenv("CONCORD_API_TOKEN")); token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	} else if key := strings.TrimSpace(os.Getenv("CONCORD_API_KEY")); key != "" {
		request.Header.Set("X-API-Key", key)
	}
	client := http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		fmt.Fprintln(stderr, "could not reach the audit verification endpoint")
		return 1
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "audit verification returned HTTP %d\n", response.StatusCode)
		return 1
	}

	var result struct {
		Valid         *bool  `json:"valid"`
		Checked       *int64 `json:"checked"`
		FirstBadEntry *int64 `json:"first_bad_entry,omitempty"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 4096))
	if err := decoder.Decode(&result); err != nil || result.Valid == nil ||
		result.Checked == nil || *result.Checked < 0 {
		fmt.Fprintln(stderr, "invalid audit verification response")
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "could not write the verification result")
		return 1
	}
	if !*result.Valid {
		return 1
	}
	return 0
}
