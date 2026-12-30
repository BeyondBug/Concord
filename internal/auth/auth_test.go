package auth

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMachineRoles(t *testing.T) {
	roles := []Role{Viewer, Triager, Admin}
	keys := make([]machineKey, 0, len(roles))
	for _, role := range roles {
		keys = append(keys, machineKey{ID: string(role), Key: rand.Text(), Role: role})
	}
	legacy := rand.Text()
	auth, err := New(t.Context(), Config{LegacyKey: legacy, KeysJSON: encodeKeys(t, keys)})
	if err != nil {
		t.Fatal(err)
	}
	for minimumIndex, minimum := range roles {
		handler := auth.Require(minimum, principalResponse)
		for keyIndex, key := range keys {
			t.Run(string(minimum)+"/"+key.ID, func(t *testing.T) {
				status := http.StatusForbidden
				if keyIndex >= minimumIndex {
					status = http.StatusOK
				}
				response := call(t, handler, "X-API-Key", key.Key, status)
				if status == http.StatusOK {
					assertPrincipal(t, response, Principal{Subject: key.ID, Kind: "api_key", Role: key.Role})
				}
			})
		}
	}
	handler := auth.Require(Admin, principalResponse)
	response := call(t, handler, "Authorization", "Bearer "+legacy, http.StatusOK)
	assertPrincipal(t, response, Principal{Subject: "legacy", Kind: "api_key", Role: Admin})
	call(t, handler, "X-API-Key", rand.Text(), http.StatusUnauthorized)
	call(t, handler, "", "", http.StatusUnauthorized)
	call(t, auth.Require("unknown", principalResponse), "X-API-Key", legacy, http.StatusForbidden)

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+legacy)
	request.Header.Set("X-API-Key", keys[0].Key)
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("explicit API key must take precedence, got %d", recorder.Code)
	}
}

func TestInvalidConfiguration(t *testing.T) {
	secret := rand.Text()
	for name, config := range map[string]Config{
		"empty":            {},
		"malformed JSON":   {KeysJSON: "invalid"},
		"non-array JSON":   {KeysJSON: "null"},
		"missing role":     {KeysJSON: encodeKeys(t, []machineKey{{ID: "reader", Key: secret}})},
		"invalid role":     {KeysJSON: encodeKeys(t, []machineKey{{ID: "reader", Key: secret, Role: "owner"}})},
		"missing ID":       {KeysJSON: encodeKeys(t, []machineKey{{Key: secret, Role: Viewer}})},
		"missing key":      {KeysJSON: encodeKeys(t, []machineKey{{ID: "reader", Role: Viewer}})},
		"duplicate key":    {LegacyKey: secret, KeysJSON: encodeKeys(t, []machineKey{{ID: "reader", Key: secret, Role: Viewer}})},
		"duplicate key ID": {LegacyKey: secret, KeysJSON: encodeKeys(t, []machineKey{{ID: "legacy", Key: rand.Text(), Role: Viewer}})},
		"missing audience": {Issuer: "https://issuer.example"},
		"missing issuer":   {Audience: "concord"},
		"plaintext issuer": {Issuer: "http://issuer.example", Audience: "concord"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(t.Context(), config); err == nil {
				t.Fatal("expected a configuration error")
			}
		})
	}
}

func encodeKeys(t *testing.T, keys []machineKey) string {
	t.Helper()
	encoded, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func principalResponse(w http.ResponseWriter, r *http.Request) {
	principal, ok := PrincipalFromContext(r.Context())
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(principal)
}

func call(t *testing.T, handler http.HandlerFunc, header, value string, status int) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if header != "" {
		request.Header.Set(header, value)
	}
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d", recorder.Code, status)
	}
	if status == http.StatusUnauthorized && recorder.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Error("missing Bearer challenge")
	}
	return recorder
}

func assertPrincipal(t *testing.T, response *httptest.ResponseRecorder, want Principal) {
	t.Helper()
	var principal Principal
	if err := json.NewDecoder(response.Body).Decode(&principal); err != nil || principal != want {
		t.Fatalf("principal = %+v, want %+v, decode error = %v", principal, want, err)
	}
}
