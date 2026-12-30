// Package auth authenticates Concord API requests and checks route roles.
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type Role string

const (
	Viewer  Role = "viewer"
	Triager Role = "triager"
	Admin   Role = "admin"
)

func (r Role) level() int {
	switch r {
	case Viewer:
		return 1
	case Triager:
		return 2
	case Admin:
		return 3
	default:
		return 0
	}
}

// Principal is the identity established for an authenticated request.
type Principal struct {
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Role    Role   `json:"role,omitempty"`
}

type principalContextKey struct{}

// PrincipalFromContext returns the identity established by Require.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

type machineKey struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Role Role   `json:"role"`
}

// Config defines machine credentials and the trusted OIDC provider.
type Config struct {
	LegacyKey  string
	KeysJSON   string
	Issuer     string
	Audience   string
	HTTPClient *http.Client
}

// Authenticator resolves requests to machine or human principals.
type Authenticator struct {
	keys []machineKey
	oidc *oidcVerifier
}

// New checks credentials configuration and discovers the OIDC provider when enabled.
func New(ctx context.Context, config Config) (*Authenticator, error) {
	var keys []machineKey
	if strings.TrimSpace(config.KeysJSON) != "" {
		if err := json.Unmarshal([]byte(config.KeysJSON), &keys); err != nil || keys == nil {
			return nil, errors.New("CONCORD_API_KEYS must be a JSON array of keys")
		}
	}
	if legacy := strings.TrimSpace(config.LegacyKey); legacy != "" {
		keys = append(keys, machineKey{ID: "legacy", Key: legacy, Role: Admin})
	}
	ids, secrets := make(map[string]bool), make(map[string]bool)
	for _, key := range keys {
		if strings.TrimSpace(key.ID) == "" || key.Key == "" ||
			strings.ContainsAny(key.Key, " \t\r\n") || key.Role.level() == 0 {
			return nil, errors.New("each API key requires an ID, a credential without whitespace, and a valid role")
		}
		if ids[key.ID] || secrets[key.Key] {
			return nil, errors.New("API key IDs and credentials must be unique")
		}
		ids[key.ID], secrets[key.Key] = true, true
	}

	verifier, err := discoverOIDC(ctx, config)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 && verifier == nil {
		return nil, errors.New("configure CONCORD_API_KEY, CONCORD_API_KEYS, or OIDC before serving")
	}
	return &Authenticator{keys: keys, oidc: verifier}, nil
}

func (a *Authenticator) authenticate(r *http.Request) (Principal, bool) {
	if value := r.Header.Get("X-API-Key"); value != "" {
		return a.machine(strings.TrimSpace(value))
	}
	scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return Principal{}, false
	}
	value = strings.TrimSpace(value)
	if principal, ok := a.machine(value); ok {
		return principal, true
	}
	if a.oidc == nil {
		return Principal{}, false
	}
	return a.oidc.verify(r.Context(), value)
}

func (a *Authenticator) machine(value string) (Principal, bool) {
	var principal Principal
	for _, key := range a.keys {
		if subtle.ConstantTimeCompare([]byte(value), []byte(key.Key)) == 1 {
			principal = Principal{Subject: key.ID, Kind: "api_key", Role: key.Role}
		}
	}
	return principal, principal.Subject != ""
}

// Require authenticates the request and enforces the minimum role.
func (a *Authenticator) Require(minimum Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := a.authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			deny(w, http.StatusUnauthorized, "Missing or invalid credential")
			return
		}
		if minimum.level() == 0 || principal.Role.level() < minimum.level() {
			deny(w, http.StatusForbidden, "Insufficient role")
			return
		}
		ctx := context.WithValue(r.Context(), principalContextKey{}, principal)
		next(w, r.WithContext(ctx))
	}
}

func deny(w http.ResponseWriter, code int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}
