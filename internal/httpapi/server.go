// Package httpapi serves the Concord read API and dashboard.
package httpapi

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strconv"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/BeyondBug/Concord/web"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Config wires the API to its dependencies.
type Config struct {
	// Pool runs the write transactions; Queries the reads.
	Pool          *pgxpool.Pool
	Queries       *db.Queries
	Auth          *auth.Authenticator
	Provider      string
	WebhookSecret []byte
	// GitHosts lists the hosts a pushed clone URL may point at, lower case.
	GitHosts []string
	Enqueue  Enqueue
	Triage   findings.TriageConfig
	GitHub   GitHub
}

type server struct {
	pool          *pgxpool.Pool
	queries       *db.Queries
	provider      string
	webhookSecret []byte
	gitHosts      []string
	enqueue       Enqueue
	triage        findings.TriageConfig
	github        GitHub
}

// NewHandler wires the API routes and the dashboard.
func NewHandler(config Config) http.Handler {
	authentication := config.Auth
	api := server{
		pool: config.Pool, queries: config.Queries, provider: config.Provider, webhookSecret: config.WebhookSecret,
		gitHosts: config.GitHosts, enqueue: config.Enqueue, triage: config.Triage, github: config.GitHub,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", web.Dashboard)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok", "service": "concord", "version": "0.1.0", "auth_enforced": true,
		})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"service": "concord", "version": "0.1.0"})
	})

	protected := func(pattern string, role auth.Role, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, authentication.Require(role, handler))
	}
	protected("GET /findings/{$}", auth.Viewer, api.listFindings)
	protected("GET /findings/severity", auth.Viewer, api.severityBreakdown)
	protected("GET /findings/incidents", auth.Viewer, api.listIncidents)
	protected("GET /findings/{finding_id}", auth.Viewer, api.getFinding)
	protected("PATCH /findings/{finding_id}", auth.Triager, api.updateFinding)
	protected("GET /findings/{finding_id}/detail", auth.Viewer, api.getFindingDetail)
	protected("GET /audit/{$}", auth.Viewer, api.listAudit)
	protected("GET /audit/verify", auth.Admin, api.verifyAudit)
	protected("GET /agents/{$}", auth.Viewer, listAgents)
	protected("GET /jobs/{job_id}", auth.Viewer, api.getJob)
	protected("POST /ingest/sarif", auth.Triager, api.ingestSarif)
	protected("GET /events/approvals/pending", auth.Viewer, api.listPendingApprovals)
	protected("POST /events/findings/{finding_id}/approve/{agent}", auth.Triager, api.approveFinding)
	protected("POST /events/findings/{finding_id}/reject", auth.Triager, api.rejectFinding)
	protected("POST /events/approvals/expire", auth.Admin, api.expireApprovals)
	if api.enqueue != nil {
		mux.HandleFunc("POST /events/github", api.githubWebhook)
	}
	return mux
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
