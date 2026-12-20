package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

func TestIAMAuth_FullOIDCPKCE_JWKS_HeaderInjection_And_SuperAdmin(t *testing.T) {
	userKey := testMLDSAKey(t)
	rootKey := testMLDSAKey(t)

	var capturedChallenge string
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/iam/.well-known/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					testAKP("pq-user", userKey.PublicKey()),
					testAKP("pq-root", rootKey.PublicKey()),
				},
			})
		case "/v1/iam/oauth/token":
			_ = r.ParseForm()
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != capturedChallenge {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			tok := testSignMLDSA65(t, userKey, "pq-user", map[string]any{
				"iss":                idp.URL,
				"sub":                "u-100",
				"preferred_username": "alice",
				"email":              "alice@hanzo.ai",
				"owner":              "hanzo",
				"organization":       "hanzo",
				"isAdmin":            true, // org admin, NOT platform SuperAdmin
				"exp":                time.Now().Add(time.Hour).Unix(),
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": tok,
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	var seenHeaders http.Header
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-ok"))
	})

	mw, err := NewIAM(context.Background(), upstream, dynamic.IAMAuth{
		Issuer:    idp.URL,
		ClientID:  "hanzo-flow",
		SkipPaths: []string{"/healthz", "/public/"},
	}, "iam-edge")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Skipped path passes through, but spoofed identity headers are stripped.
	seenHeaders = nil
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/healthz", nil)
	req.Header.Set("X-User-IsAdmin", "true")
	req.Header.Set("X-Hanzo-SuperAdmin", "true")
	req.Header.Set("X-User-Id", "forged")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	if seenHeaders.Get("X-User-IsAdmin") != "" || seenHeaders.Get("X-Hanzo-SuperAdmin") != "" || seenHeaders.Get("X-User-Id") != "" {
		t.Fatalf("spoofed headers leaked upstream: %v", seenHeaders)
	}

	// 2. Unauthenticated API request returns 401 + WWW-Authenticate Bearer.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/v1/flows", nil)
	req.Header.Set("Accept", "application/json")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("API unauth status = %d, want 401", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer ") {
		t.Errorf("missing WWW-Authenticate header: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// 3. Unauthenticated browser request redirects to /auth/login?next=/dashboard.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/dashboard", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login?next=%2Fdashboard" {
		t.Fatalf("browser redirect = %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 4. Full PKCE login -> callback -> session cookie -> authenticated upstream headers.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/auth/login?next=/dashboard", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("/auth/login status = %d, want 302", rec.Code)
	}
	authURL, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	capturedChallenge = authURL.Query().Get("code_challenge")
	if authURL.Query().Get("code_challenge_method") != "S256" || capturedChallenge == "" {
		t.Fatalf("missing PKCE S256 challenge: %v", authURL.Query())
	}
	state := authURL.Query().Get("state")
	txCookies := rec.Result().Cookies()

	cbRec := httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/callback?code=code-xyz&state="+url.QueryEscape(state), nil)
	cbReq.Header.Set("X-Forwarded-Proto", "https")
	for _, ck := range txCookies {
		cbReq.AddCookie(ck)
	}
	mw.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/dashboard" {
		t.Fatalf("/callback failed: %d loc=%q body=%s", cbRec.Code, cbRec.Header().Get("Location"), cbRec.Body.String())
	}
	var session []*http.Cookie
	for _, ck := range cbRec.Result().Cookies() {
		if strings.HasPrefix(ck.Name, iamSessionCookie) && ck.Value != "" {
			session = append(session, ck)
		}
	}
	if len(session) == 0 || !session[0].HttpOnly || !session[0].Secure {
		t.Fatalf("expected Secure HttpOnly session cookie, got %v", cbRec.Result().Cookies())
	}

	// Authenticated request with session cookie + spoofed admin header.
	seenHeaders = nil
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/dashboard", nil)
	for _, ck := range session {
		req.AddCookie(ck)
	}
	req.Header.Set("X-User-IsAdmin", "true")
	req.Header.Set("X-Hanzo-SuperAdmin", "true")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated request status = %d, want 200", rec.Code)
	}
	if seenHeaders.Get("X-User-Id") != "u-100" || seenHeaders.Get("X-Org-Id") != "hanzo" || seenHeaders.Get("X-Hanzo-User") != "alice" {
		t.Errorf("unexpected upstream identity headers: %v", seenHeaders)
	}
	if !strings.HasPrefix(seenHeaders.Get("Authorization"), "Bearer ") {
		t.Errorf("expected Bearer JWT forwarded upstream")
	}
	// Org isAdmin MUST NOT become platform SuperAdmin.
	if seenHeaders.Get("X-User-IsAdmin") != "false" || seenHeaders.Get("X-Hanzo-SuperAdmin") != "false" || seenHeaders.Get("X-User-IsOrgAdmin") != "true" {
		t.Errorf("SuperAdmin predicate violated: isAdmin=%q superAdmin=%q orgAdmin=%q",
			seenHeaders.Get("X-User-IsAdmin"), seenHeaders.Get("X-Hanzo-SuperAdmin"), seenHeaders.Get("X-User-IsOrgAdmin"))
	}

	// 5. ML-DSA-65 Bearer token with owner == "admin" grants SuperAdmin.
	seenHeaders = nil
	adminJWT := testSignMLDSA65(t, rootKey, "pq-root", map[string]any{
		"iss":                idp.URL,
		"sub":                "u-root",
		"preferred_username": "z",
		"owner":              "admin",
		"organization":       "admin",
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/v1/admin", nil)
	req.Header.Set("Authorization", "Bearer "+adminJWT)
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin bearer status = %d, want 200", rec.Code)
	}
	if seenHeaders.Get("X-User-IsAdmin") != "true" || seenHeaders.Get("X-Hanzo-SuperAdmin") != "true" {
		t.Errorf("owner==admin did not grant SuperAdmin: %v", seenHeaders)
	}

	// 6. Expired & alg=none JWTs rejected.
	expJWT := testSignMLDSA65(t, userKey, "pq-user", map[string]any{
		"iss": idp.URL,
		"sub": "u-old",
		"exp": time.Now().Add(-time.Minute).Unix(),
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/v1/flows", nil)
	req.Header.Set("Authorization", "Bearer "+expJWT)
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expired token status = %d, want 401", rec.Code)
	}

	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + idp.URL + `","sub":"evil","owner":"admin","exp":9999999999}`))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://flow.hanzo.ai/v1/flows", nil)
	req.Header.Set("Authorization", "Bearer "+noneHdr+"."+nonePay+".")
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("alg=none status = %d, want 401", rec.Code)
	}

	// 7. Logout clears session cookie.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "https://flow.hanzo.ai/auth/logout", nil)
	for _, ck := range session {
		req.AddCookie(ck)
	}
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", rec.Code)
	}
	cleared := false
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == iamSessionCookie && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("logout did not clear session cookie: %v", rec.Result().Cookies())
	}
	if got := rec.Header().Get("Cache-Control"); got != iamPrivateCacheControl {
		t.Errorf("logout Cache-Control = %q, want %q", got, iamPrivateCacheControl)
	}
}

func TestIAMAuth_AuthenticatedCacheIsolation(t *testing.T) {
	pqKey := testMLDSAKey(t)
	jwk := testAKP("pq-iso", pqKey.PublicKey())
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	defer idp.Close()

	// Downstream simulates staticFiles setting a shared-cache HTML header.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=0, s-maxage=60")
		w.Header().Set("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>dashboard</html>"))
	})

	mw, err := NewIAM(context.Background(), next, dynamic.IAMAuth{
		Issuer:   idp.URL,
		JWKSURL:  idp.URL + "/.well-known/jwks",
		Optional: true,
	}, "iam-cache-isolation")
	if err != nil {
		t.Fatalf("NewIAM: %v", err)
	}

	// 1. Authenticated request: public/s-maxage MUST be rewritten to private no-store + Vary: Authorization, Cookie.
	tok := testSignMLDSA65(t, pqKey, "pq-iso", map[string]any{
		"iss": idp.URL,
		"sub": "u-iso",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auth status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != iamPrivateCacheControl {
		t.Fatalf("authenticated Cache-Control = %q, want %q", got, iamPrivateCacheControl)
	}
	vary := rec.Header().Get("Vary")
	for _, want := range []string{"Accept-Encoding", "Authorization", "Cookie"} {
		if !strings.Contains(vary, want) {
			t.Errorf("authenticated Vary = %q, missing %q", vary, want)
		}
	}

	// 2. Anonymous request under Optional: true preserves downstream public Cache-Control.
	anonRec := httptest.NewRecorder()
	anonReq := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/", nil)
	mw.ServeHTTP(anonRec, anonReq)
	if anonRec.Code != http.StatusOK {
		t.Fatalf("anon status = %d, want 200", anonRec.Code)
	}
	if got := anonRec.Header().Get("Cache-Control"); got != "public, max-age=0, s-maxage=60" {
		t.Fatalf("anonymous Cache-Control = %q, want downstream public policy", got)
	}
}
