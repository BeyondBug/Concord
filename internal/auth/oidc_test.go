package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOIDCAuthentication(t *testing.T) {
	key := generateSigningKey(t)
	idp := testIssuer(t, &key.PublicKey)
	ctx, cancel := context.WithCancel(t.Context())
	auth, err := New(ctx, Config{Issuer: idp.URL, Audience: "concord-api", HTTPClient: idp.Client()})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{Viewer, Triager, Admin} {
		claims := accessClaims(idp.URL, role)
		value := signedToken(t, key, "at+jwt", claims)
		response := call(t, auth.Require(Viewer, principalResponse), "Authorization", "Bearer "+value, http.StatusOK)
		assertPrincipal(t, response, Principal{Subject: "user-17", Kind: "oidc", Name: "Reader", Role: role})

		status := http.StatusForbidden
		if role == Admin {
			status = http.StatusOK
		}
		call(t, auth.Require(Admin, principalResponse), "Authorization", "Bearer "+value, status)
	}

	for _, role := range []Role{"", "owner"} {
		value := signedToken(t, key, "application/at+jwt", accessClaims(idp.URL, role))
		call(t, auth.Require(Viewer, principalResponse), "Authorization", "Bearer "+value, http.StatusForbidden)
	}

	other := generateSigningKey(t)
	for _, tc := range []struct {
		name  string
		key   *rsa.PrivateKey
		typ   string
		field string
		value any
	}{
		{"wrong audience", key, "at+jwt", "aud", "different-api"},
		{"wrong issuer", key, "at+jwt", "iss", "https://other.example"},
		{"expired", key, "at+jwt", "exp", time.Now().Add(-time.Hour).Unix()},
		{"not yet valid", key, "at+jwt", "nbf", time.Now().Add(time.Hour).Unix()},
		{"no subject", key, "at+jwt", "sub", ""},
		{"no token ID", key, "at+jwt", "jti", ""},
		{"wrong type", key, "JWT", "", nil},
		{"wrong signing key", other, "at+jwt", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := accessClaims(idp.URL, Admin)
			if tc.field != "" {
				claims[tc.field] = tc.value
			}
			token := signedToken(t, tc.key, tc.typ, claims)
			call(t, auth.Require(Viewer, principalResponse), "Authorization", "Bearer "+token, http.StatusUnauthorized)
		})
	}
	value := signedToken(t, key, "at+jwt", accessClaims(idp.URL, Viewer))
	call(t, auth.Require(Viewer, principalResponse), "X-API-Key", value, http.StatusUnauthorized)
	call(t, auth.Require(Viewer, principalResponse), "Authorization", "Bearer ###.invalid", http.StatusUnauthorized)
}

func generateSigningKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testIssuer(t *testing.T, public *rsa.PublicKey) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			issuer := "https://" + r.Host
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "jwks_uri": issuer + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func accessClaims(issuer string, role Role) map[string]any {
	return map[string]any{
		"iss": issuer, "aud": []string{"concord-api"}, "sub": "user-17",
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"jti": "token-21", "client_id": "concord-client", "role": role, "name": "Reader",
	}
}

func signedToken(t *testing.T, key *rsa.PrivateKey, tokenType string, claims map[string]any) string {
	t.Helper()
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	unsigned := encode(map[string]string{"kid": "test-key", "alg": "RS256", "typ": tokenType}) + "." + encode(claims)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}
