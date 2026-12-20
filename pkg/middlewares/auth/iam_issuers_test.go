package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

// platformEdge is an IAM edge configured with a platform issuer whose keys come from a test IdP.
func platformEdge(t *testing.T, configured string, keys ...map[string]any) func(bearer string) int {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(idp.Close)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mw, err := NewIAM(context.Background(), upstream, dynamic.IAMAuth{Issuer: configured, JWKSURL: idp.URL}, "iam-issuers")
	if err != nil {
		t.Fatal(err)
	}
	return func(bearer string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/v1/x", nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		mw.ServeHTTP(rec, req)
		return rec.Code
	}
}

func TestIAMAuth_TheDefaultIssuerIsTheCanonicalHost(t *testing.T) {
	mw, err := NewIAM(context.Background(), http.NotFoundHandler(), dynamic.IAMAuth{}, "iam-default")
	if err != nil {
		t.Fatal(err)
	}
	a := mw.(*iamAuth)
	if a.cfg.Issuer != "https://hanzo.ai" || a.cfg.JWKSURL != "https://hanzo.ai/v1/iam/.well-known/jwks" {
		t.Fatalf("default issuer %q, JWKS %q", a.cfg.Issuer, a.cfg.JWKSURL)
	}
	if want := []string{"https://hanzo.ai", "https://hanzo.id"}; !slices.Equal(slices.Sorted(slices.Values(a.issuers)), want) {
		t.Fatalf("trusted issuers %v, want %v", a.issuers, want)
	}
}

func TestIAMAuth_PlatformIssuersAreEachMatchedExactly(t *testing.T) {
	sk := testMLDSAKey(t)
	for _, configured := range []string{"https://hanzo.ai", "https://hanzo.id"} {
		status := platformEdge(t, configured, testAKP("pq-1", sk.PublicKey()))
		for _, iss := range []string{"https://hanzo.ai", "https://hanzo.id"} {
			if got := status(testSignMLDSA65(t, sk, "pq-1", testClaims(iss))); got != http.StatusOK {
				t.Fatalf("configured %q: platform issuer %q got status %d, want 200", configured, iss, got)
			}
		}
		for _, iss := range []string{
			"", "https://hanzo.ai/acme", "https://hanzo.ai/", "https://hanzo.ai//", "https://hanzo.id/acme",
			"https://hanzo.ai.evil.example", "https://hanzo", "https://HANZO.AI", "http://hanzo.ai",
		} {
			if got := status(testSignMLDSA65(t, sk, "pq-1", testClaims(iss))); got == http.StatusOK {
				t.Fatalf("configured %q: iss %q was accepted", configured, iss)
			}
		}
	}
}

func TestIAMAuth_AnIssuerThatIsNotThePlatformsIsTheOnlyOne(t *testing.T) {
	sk := testMLDSAKey(t)
	status := platformEdge(t, "https://iam.example", testAKP("pq-1", sk.PublicKey()))
	if got := status(testSignMLDSA65(t, sk, "pq-1", testClaims("https://iam.example"))); got != http.StatusOK {
		t.Fatalf("the configured issuer got status %d, want 200", got)
	}
	for _, iss := range []string{"https://hanzo.ai", "https://hanzo.id", "https://iam.example/acme"} {
		if got := status(testSignMLDSA65(t, sk, "pq-1", testClaims(iss))); got == http.StatusOK {
			t.Fatalf("iss %q was accepted by an edge configured for another issuer", iss)
		}
	}
}

func TestIAMJWKS_AnAnswerWithNoUsableKeyKeepsTheHeldSet(t *testing.T) {
	idp := newJWKSIdP(t)
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()))
	c, clk := newJWKSCacheUnderTest(t, idp, 10*time.Minute)
	ctx := context.Background()
	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatal(err)
	}

	// IAM answers 200 with a key set that holds nothing usable.
	idp.set(false, map[string]any{"kty": "oct", "kid": "x"})
	clk.advance(11 * time.Minute)
	before := idp.count()
	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatalf("an answer with no usable key replaced the held set: %v", err)
	}
	if idp.count() == before {
		t.Fatal("the stale set was not fetched again, the test proves nothing")
	}

	// It is a failed read: it does not make the set younger.
	clk.advance(c.maxStale())
	if _, err := c.pqKey(ctx, "a"); err == nil {
		t.Fatal("an empty answer kept a set served past maxStale")
	}
}
