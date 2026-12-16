// Package httpapi serves the Concord read API and dashboard.
package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/web"
)

type server struct {
	queries  *db.Queries
	provider string
}

// NewHandler wires the read routes to a PostgreSQL query set.
func NewHandler(queries *db.Queries, apiKey, provider string) http.Handler {
	api := server{queries: queries, provider: provider}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", web.Dashboard)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok", "service": "concord", "version": "0.1.0", "auth_enforced": apiKey != "",
		})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"service": "concord", "version": "0.1.0"})
	})

	read := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if apiKey != "" && !matchesKey(r, apiKey) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				problem(w, http.StatusUnauthorized, "Missing or invalid API key")
				return
			}
			handler(w, r)
		})
	}
	read("GET /findings/{$}", api.listFindings)
	read("GET /findings/severity", api.severityBreakdown)
	read("GET /findings/incidents", api.listIncidents)
	read("GET /findings/{finding_id}", api.getFinding)
	read("GET /findings/{finding_id}/detail", api.getFindingDetail)
	read("GET /audit/{$}", api.listAudit)
	read("GET /agents/{$}", listAgents)
	return mux
}

func matchesKey(r *http.Request, expected string) bool {
	key := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if r.Header.Get("X-API-Key") == "" {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if strings.EqualFold(scheme, "Bearer") {
			key = strings.TrimSpace(token)
		}
	}
	return subtle.ConstantTimeCompare([]byte(key), []byte(expected)) == 1
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("write HTTP response: %v", err)
	}
}

func problem(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

func dbProblem(w http.ResponseWriter, err error) {
	log.Printf("read from PostgreSQL: %v", err)
	problem(w, http.StatusInternalServerError, "Internal server error")
}

func queryLimit(w http.ResponseWriter, r *http.Request, fallback, maximum int32) (url.Values, int32, bool) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		problem(w, http.StatusUnprocessableEntity, "Invalid query parameters")
		return nil, 0, false
	}
	if !values.Has("limit") {
		return values, fallback, true
	}
	limit, err := strconv.ParseInt(values.Get("limit"), 10, 32)
	if err != nil || limit < 1 || limit > int64(maximum) {
		problem(w, http.StatusUnprocessableEntity, "Invalid limit")
		return nil, 0, false
	}
	return values, int32(limit), true
}

func listAgents(w http.ResponseWriter, _ *http.Request) {
	type agent struct {
		Domain      string  `json:"domain"`
		Reliability float64 `json:"reliability"`
		Backing     string  `json:"backing"`
		Kind        string  `json:"kind"`
		Status      string  `json:"status"`
		Detail      string  `json:"detail"`
	}
	domains := []struct{ name, backing, kind string }{
		{"infra", "Terraform pattern scanner", "builtin"},
		{"cicd", "Kubernetes manifest scanner", "builtin"},
		{"security", "Source-code pattern scanner", "builtin"},
		{"kubernetes", "kagent (MCP)", "external"},
		{"observability", "HolmesGPT (REST)", "external"},
	}
	agents := make([]agent, 0, len(domains))
	for _, domain := range domains {
		agents = append(agents, agent{
			Domain: domain.name, Backing: domain.backing, Kind: domain.kind,
			Status: "blocked", Detail: "Agent execution is unavailable in this server build",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents, "active": 0, "blocked": len(agents)})
}
