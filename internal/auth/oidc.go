package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

type oidcVerifier struct {
	issuer   string
	verifier *oidc.IDTokenVerifier
}

func discoverOIDC(ctx context.Context, config Config) (*oidcVerifier, error) {
	issuer := strings.TrimSpace(config.Issuer)
	audience := strings.TrimSpace(config.Audience)
	if issuer == "" && audience == "" {
		return nil, nil
	}
	if !isHTTPSURL(issuer) || strings.Contains(issuer, "?") || audience == "" {
		return nil, errors.New("OIDC requires an HTTPS CONCORD_OIDC_ISSUER and CONCORD_OIDC_AUDIENCE")
	}

	client := http.Client{Timeout: 5 * time.Second}
	if config.HTTPClient != nil {
		client.Transport = config.HTTPClient.Transport
	}
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if !isHTTPSURL(r.URL.String()) || len(via) >= 5 {
			return errors.New("OIDC endpoint redirect rejected")
		}
		return nil
	}
	ctx = oidc.ClientContext(ctx, &client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, errors.New("could not discover the OIDC provider")
	}
	var metadata struct {
		SigningKeysURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&metadata); err != nil || !isHTTPSURL(metadata.SigningKeysURL) {
		return nil, errors.New("OIDC discovery requires an HTTPS jwks_uri")
	}
	return &oidcVerifier{
		issuer:   issuer,
		verifier: provider.VerifierContext(ctx, &oidc.Config{ClientID: audience}),
	}, nil
}

func isHTTPSURL(value string) bool {
	location, err := url.Parse(value)
	return err == nil && location.Scheme == "https" && location.Hostname() != "" &&
		location.User == nil && location.Fragment == ""
}

func (v *oidcVerifier) verify(ctx context.Context, value string) (Principal, bool) {
	if !hasAccessTokenType(value) {
		return Principal{}, false
	}
	token, err := v.verifier.Verify(ctx, value)
	if err != nil || token.Issuer != v.issuer || strings.TrimSpace(token.Subject) == "" {
		return Principal{}, false
	}

	var claims struct {
		Name     string `json:"name"`
		Role     Role   `json:"role"`
		ClientID string `json:"client_id"`
		TokenID  string `json:"jti"`
	}
	if err := token.Claims(&claims); err != nil || claims.ClientID == "" ||
		claims.TokenID == "" || token.IssuedAt.IsZero() {
		return Principal{}, false
	}
	return Principal{Subject: token.Subject, Kind: "oidc", Name: claims.Name, Role: claims.Role}, true
}

func hasAccessTokenType(token string) bool {
	encoded, _, ok := strings.Cut(token, ".")
	if !ok || len(encoded) > 4096 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	var header struct {
		Type string `json:"typ"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return false
	}
	return strings.EqualFold(header.Type, "at+jwt") || strings.EqualFold(header.Type, "application/at+jwt")
}
