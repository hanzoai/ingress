package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

// cookieEdge is an IAM edge on app.hanzo.ai whose IdP publishes one ML-DSA-65 key and
// answers every code exchange with token. seen is the request the upstream last got.
type cookieEdge struct {
	mw   http.Handler
	seen http.Header
}

func newCookieEdge(t *testing.T, domain string, pad int) (*cookieEdge, string) {
	t.Helper()
	sk := testMLDSAKey(t)
	var token string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/iam/.well-known/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{testAKP("pq-1", sk.PublicKey())}})
		case "/v1/iam/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	claims := testClaims(idp.URL)
	claims["pad"] = strings.Repeat("x", pad)
	token = testSignMLDSA65(t, sk, "pq-1", claims)

	e := &cookieEdge{}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.seen = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})
	mw, err := NewIAM(context.Background(), upstream, dynamic.IAMAuth{
		Issuer:       idp.URL,
		ClientID:     "app",
		CookieDomain: domain,
	}, "iam-cookie")
	if err != nil {
		t.Fatal(err)
	}
	e.mw = mw
	return e, token
}

// login drives /auth/login and /callback and returns the callback's response.
func (e *cookieEdge) login(t *testing.T) *http.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/auth/login?next=/dash", nil)
	e.mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("/auth/login status %d", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cb := httptest.NewRecorder()
	creq := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	for _, ck := range rec.Result().Cookies() {
		creq.AddCookie(ck)
	}
	e.mw.ServeHTTP(cb, creq)
	return cb.Result()
}

func sessionPieces(cookies []*http.Cookie) []*http.Cookie {
	var out []*http.Cookie
	for _, ck := range cookies {
		if ck.Name == iamSessionCookie || strings.HasPrefix(ck.Name, iamSessionCookie+".") {
			out = append(out, ck)
		}
	}
	return out
}

func (e *cookieEdge) get(cookies ...*http.Cookie) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/v1/x", nil)
	req.Header.Set("Accept", "application/json")
	for _, ck := range cookies {
		req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	e.mw.ServeHTTP(rec, req)
	return rec
}

func TestIAMAuth_SessionCookie_LongTokenInPieces(t *testing.T) {
	for _, domain := range []string{"hanzo.ai", ""} {
		t.Run("domain="+domain, func(t *testing.T) {
			e, token := newCookieEdge(t, domain, 600)
			if len(token) < 5300 || len(token) > 5600 {
				t.Fatalf("token is %d bytes, want about 5300", len(token))
			}
			resp := e.login(t)
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/dash" {
				t.Fatalf("/callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}

			for _, line := range resp.Header.Values("Set-Cookie") {
				nameValue, _, _ := strings.Cut(line, ";")
				if len(nameValue) >= 4096 {
					t.Errorf("Set-Cookie name=value is %d bytes", len(nameValue))
				}
			}
			pieces := sessionPieces(resp.Cookies())
			if len(pieces) < 2 {
				t.Fatalf("a %d byte token came back in %d cookie(s)", len(token), len(pieces))
			}
			var joined string
			for i, ck := range pieces {
				want := iamSessionCookie
				if i > 0 {
					want += "." + strconv.Itoa(i)
				}
				if ck.Name != want {
					t.Errorf("piece %d is named %q, want %q", i, ck.Name, want)
				}
				if len(ck.Name)+len(ck.Value) >= 4096 {
					t.Errorf("piece %q is %d bytes", ck.Name, len(ck.Name)+len(ck.Value))
				}
				if !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != domain {
					t.Errorf("piece %q: Secure=%v HttpOnly=%v Path=%q Domain=%q", ck.Name, ck.Secure, ck.HttpOnly, ck.Path, ck.Domain)
				}
				joined += ck.Value
			}
			if joined != token {
				t.Fatal("the pieces do not join to the token IAM issued")
			}

			// A browser sends the pieces in any order; the upstream gets the whole token.
			reversed := make([]*http.Cookie, len(pieces))
			for i, ck := range pieces {
				reversed[len(pieces)-1-i] = ck
			}
			for _, order := range [][]*http.Cookie{pieces, reversed} {
				if rec := e.get(order...); rec.Code != http.StatusOK {
					t.Fatalf("session replay: status %d", rec.Code)
				}
				if got := e.seen.Get("Authorization"); got != "Bearer "+token {
					t.Fatalf("upstream Authorization is %d bytes, want the %d byte token", len(got), len(token))
				}
				if e.seen.Get("X-User-Id") != "u-1" {
					t.Fatalf("upstream identity: %v", e.seen)
				}
			}

			// A lost piece is a bad token, not a partial session.
			if rec := e.get(pieces[0]); rec.Code != http.StatusUnauthorized {
				t.Fatalf("one piece of two: status %d, want 401", rec.Code)
			}
		})
	}
}

func TestIAMAuth_SessionCookie_OnlyTheSessionNameIsRead(t *testing.T) {
	e, token := newCookieEdge(t, "hanzo.ai", 0)
	for _, name := range []string{defaultIAMCookieName, "hanzo_iam_token", "access_token", "__Host-hanzo_iam_token"} {
		if rec := e.get(&http.Cookie{Name: name, Value: token}); rec.Code != http.StatusUnauthorized {
			t.Errorf("cookie %q authenticated: status %d, want 401", name, rec.Code)
		}
	}
	if rec := e.get(&http.Cookie{Name: iamSessionCookie, Value: token}); rec.Code != http.StatusOK {
		t.Errorf("session cookie: status %d, want 200", rec.Code)
	}
}

func TestIAMAuth_SessionCookie_TokenTooLongRefusesSignIn(t *testing.T) {
	e, token := newCookieEdge(t, "hanzo.ai", 40000)
	resp := e.login(t)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a %d byte token: status %d, want 502", len(token), resp.StatusCode)
	}
	if got := sessionPieces(resp.Cookies()); len(got) != 0 {
		t.Fatalf("sign-in was refused yet %d session cookie(s) were set", len(got))
	}
}

func TestIAMAuth_Logout_ExpiresEveryPiece(t *testing.T) {
	e, _ := newCookieEdge(t, "hanzo.ai", 600)
	pieces := sessionPieces(e.login(t).Cookies())
	if len(pieces) < 2 {
		t.Fatalf("want a token in pieces, got %d", len(pieces))
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://app.hanzo.ai/auth/logout", nil)
	for _, ck := range pieces {
		req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	e.mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status %d", rec.Code)
	}
	cleared := map[string]*http.Cookie{}
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 && ck.Value == "" {
			cleared[ck.Name] = ck
		}
	}
	for _, ck := range pieces {
		got := cleared[ck.Name]
		if got == nil {
			t.Errorf("logout left %q set", ck.Name)
			continue
		}
		if !got.Secure || got.Path != "/" || got.Domain != "hanzo.ai" {
			t.Errorf("expiry of %q: Secure=%v Path=%q Domain=%q", ck.Name, got.Secure, got.Path, got.Domain)
		}
	}
	if cleared[defaultIAMCookieName+"_tx"] == nil {
		t.Errorf("logout left the transaction cookie set: %v", rec.Result().Cookies())
	}
}

// A sibling host can set a cookie whose name only looks like the session cookie, a
// Unicode space in front of it. The edge reads a name byte for byte, so such a cookie
// neither stands in for the real one nor adds a piece to it.
func TestIAMAuth_SessionCookie_LookalikeNamesAreOtherCookies(t *testing.T) {
	get := func(e *cookieEdge, jar string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/v1/x", nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cookie", jar)
		e.mw.ServeHTTP(rec, req)
		return rec.Code
	}
	one, token := newCookieEdge(t, "hanzo.ai", 0)
	genuine := iamSessionCookie + "=" + token
	two, _ := newCookieEdge(t, "hanzo.ai", 600)
	pieces := sessionPieces(two.login(t).Cookies())
	if len(pieces) != 2 {
		t.Fatalf("want a token in two pieces, got %d", len(pieces))
	}
	for _, fake := range []string{"\u0085", "\u00a0", "\u2000", "\u3000", "\u205f", "\x0b", "\x0c"} {
		if got := get(one, fake+genuine); got != http.StatusUnauthorized {
			t.Errorf("%q in front of the name: status %d, want 401", fake, got)
		}
		if got := get(one, fake+iamSessionCookie+"=evil; "+genuine); got != http.StatusOK {
			t.Errorf("%q cookie shadowed the real one: status %d, want 200", fake, got)
		}
		if got := get(one, genuine+"; "+fake+iamSessionCookie+".1=evil"); got != http.StatusOK {
			t.Errorf("%q piece was joined to the token: status %d, want 200", fake, got)
		}
		jar := pieces[0].Name + "=" + pieces[0].Value + "; " + fake + pieces[1].Name + "=evil; " + pieces[1].Name + "=" + pieces[1].Value
		if got := get(two, jar); got != http.StatusOK {
			t.Errorf("%q piece shadowed the real piece: status %d, want 200", fake, got)
		}
	}
}
