package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/BeyondBug/Concord/internal/auth"
	"github.com/BeyondBug/Concord/internal/store/db"
	"github.com/jackc/pgx/v5"
)

// GitHub logins: letters, digits and single hyphens, at most 39 characters. Bots ([bot]) never match.
var githubLogin = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

type command struct {
	approve        bool
	agent, finding string
	reason         string
}

// parseCommand reads `/approve <agent> <finding>` or `/reject <finding> [reason]` from the first line.
func parseCommand(body string) (command, bool) {
	line, _, _ := strings.Cut(strings.TrimSpace(body), "\n")
	fields := strings.Fields(line)
	switch {
	case len(fields) == 3 && fields[0] == "/approve" && agentName.MatchString(fields[1]) && findingID.MatchString(fields[2]):
		return command{approve: true, agent: fields[1], finding: fields[2]}, true
	case len(fields) >= 2 && fields[0] == "/reject" && findingID.MatchString(fields[1]):
		reason := strings.Join(fields[2:], " ")
		if reason == "" {
			reason = "rejected by reviewer"
		}
		return command{finding: fields[1], reason: reason}, len(reason) <= 500
	}
	return command{}, false
}

func (s server) githubComment(w http.ResponseWriter, r *http.Request, body []byte) {
	var event struct {
		Action  string `json:"action"`
		Comment struct {
			Body string `json:"body"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		} `json:"comment"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		problem(w, http.StatusBadRequest, "Body must be a JSON object")
		return
	}
	ignore := func(reason string) {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": reason})
	}
	// Edits are ignored so changing an old comment cannot replay a decision.
	if event.Action != "created" {
		ignore("only new comments are commands")
		return
	}
	cmd, ok := parseCommand(event.Comment.Body)
	if !ok {
		ignore("not a Concord command")
		return
	}
	ctx, repo, login := r.Context(), event.Repository.FullName, event.Comment.User.Login
	if !repoName.MatchString(repo) {
		problem(w, http.StatusBadRequest, "repository.full_name is not owner/name")
		return
	}
	row, err := s.queries.GetFinding(ctx, cmd.finding)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && row.Repo != repo {
		// A writer on one repository must not decide another repository's findings.
		ignore("finding not found in this repository")
		return
	}
	if err != nil {
		dbProblem(w, err)
		return
	}

	principal := auth.Principal{Subject: "github:" + login, Kind: "github_comment", Name: login, Role: auth.Triager}
	actor, _ := json.Marshal(principal)
	if denied := s.github.canWrite(ctx, repo, login); denied != "" {
		if _, err := s.queries.AppendAudit(ctx, db.AppendAuditParams{FindingID: row.ID, Path: row.Path,
			Reason: "approval_command_ignored: " + denied, CorrelationID: "approval", Actor: actor}); err != nil {
			dbProblem(w, err)
			return
		}
		ignore(denied)
		return
	}

	if cmd.approve {
		response, err := s.approve(ctx, cmd.finding, cmd.agent, principal, actor)
		if err == nil {
			writeJSON(w, http.StatusAccepted, response)
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			dbProblem(w, err)
			return
		}
	} else if err := s.reject(ctx, cmd.finding, cmd.reason, principal, actor); err == nil {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "rejected", "finding_id": cmd.finding,
			"approver": principal, "persisted": true, "reason": cmd.reason})
		return
	} else if !errors.Is(err, pgx.ErrNoRows) {
		dbProblem(w, err)
		return
	}
	ignore("finding is not pending, or the agent was not a candidate")
}

// canWrite returns "" when login has write access to repo, or why the command is refused.
// It fails closed: no token, a bad login or a GitHub error all refuse.
func (g GitHub) canWrite(ctx context.Context, repo, login string) string {
	if !githubLogin.MatchString(login) {
		return fmt.Sprintf("%q is not a GitHub user login", login)
	}
	if g.Token == "" {
		return "cannot check write access for " + login + ": GITHUB_TOKEN is not set"
	}
	api := strings.TrimRight(g.API, "/")
	if api == "" {
		api = "https://api.github.com"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		api+"/repos/"+repo+"/collaborators/"+url.PathEscape(login)+"/permission", nil)
	if err != nil {
		return "cannot check write access for " + login
	}
	request.Header.Set("Authorization", "Bearer "+g.Token)
	request.Header.Set("Accept", "application/vnd.github+json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "cannot check write access for " + login
	}
	defer response.Body.Close()
	var permission struct {
		Permission string `json:"permission"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&permission) != nil {
		return "cannot check write access for " + login
	}
	// The legacy field folds maintain into write and triage into read.
	if permission.Permission != "admin" && permission.Permission != "write" {
		return login + " does not have write access"
	}
	return ""
}
