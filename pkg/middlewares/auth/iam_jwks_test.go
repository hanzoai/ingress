package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// jwksIdP serves a JWKS it can change and counts how often it is asked.
type jwksIdP struct {
	srv     *httptest.Server
	mu      sync.Mutex
	keys    []map[string]any
	fail    bool
	delay   time.Duration
	fetches int
}

func newJWKSIdP(t *testing.T) *jwksIdP {
	t.Helper()
	i := &jwksIdP{}
	i.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		i.fetches++
		fail, keys, delay := i.fail, i.keys, i.delay
		i.mu.Unlock()
		time.Sleep(delay)
		if fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(i.srv.Close)
	return i
}

func (i *jwksIdP) set(fail bool, keys ...map[string]any) {
	i.mu.Lock()
	i.fail, i.keys = fail, keys
	i.mu.Unlock()
}

func (i *jwksIdP) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetches
}

type jwksClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *jwksClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *jwksClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newJWKSCacheUnderTest(t *testing.T, idp *jwksIdP, ttl time.Duration) (*iamJWKSCache, *jwksClock) {
	t.Helper()
	clk := &jwksClock{t: time.Unix(1_800_000_000, 0)}
	c := newIAMJWKSCache(idp.srv.URL, idp.srv.Client(), ttl)
	c.now = clk.now
	return c, clk
}

func TestIAMJWKS_UnknownKidRefetchesAtMostOncePerFloor(t *testing.T) {
	idp := newJWKSIdP(t)
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()))
	c, clk := newJWKSCacheUnderTest(t, idp, 10*time.Minute)
	ctx := context.Background()

	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	flood := func() {
		var wg sync.WaitGroup
		for range 50 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.pqKey(ctx, "unknown"); err == nil {
					t.Error("an unknown kid resolved")
				}
			}()
		}
		wg.Wait()
	}
	flood()
	if got := idp.count(); got != 1 {
		t.Fatalf("50 unknown kids inside the floor made %d fetches, want 1", got)
	}

	clk.advance(iamJWKSRefetchFloor + time.Second)
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()), testAKP("b", testMLDSAKey(t).PublicKey()))
	if _, err := c.pqKey(ctx, "b"); err != nil {
		t.Fatalf("a key published after the last fetch was not found: %v", err)
	}
	if got := idp.count(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
	flood()
	if got := idp.count(); got != 2 {
		t.Fatalf("50 unknown kids after a fetch made %d fetches, want 2 in all", got)
	}
}

func TestIAMJWKS_ASetPastTheStaleBoundIsNotServed(t *testing.T) {
	idp := newJWKSIdP(t)
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()))
	ttl := 10 * time.Minute
	c, clk := newJWKSCacheUnderTest(t, idp, ttl)
	ctx := context.Background()
	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatal(err)
	}

	// The IdP goes down: the set is served for a while, so a blip is not an outage...
	idp.set(true)
	clk.advance(ttl + time.Minute)
	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatalf("a set inside the stale bound was refused: %v", err)
	}
	if idp.count() != 2 {
		t.Fatalf("fetches = %d, want 2 (the failed refresh)", idp.count())
	}
	// ...and past max(4 x TTL, 1 h) it is not, so a removed key cannot verify for as
	// long as the IdP stays down.
	clk.advance(time.Hour)
	if _, err := c.pqKey(ctx, "a"); err == nil {
		t.Fatal("a set past the stale bound was served")
	}
}

func TestIAMJWKS_ARemovedKeyStopsVerifying(t *testing.T) {
	idp := newJWKSIdP(t)
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()), testAKP("b", testMLDSAKey(t).PublicKey()))
	ttl := 10 * time.Minute
	c, clk := newJWKSCacheUnderTest(t, idp, ttl)
	ctx := context.Background()
	if _, err := c.pqKey(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	idp.set(false, testAKP("b", testMLDSAKey(t).PublicKey()))
	clk.advance(ttl + time.Second)
	if _, err := c.pqKey(ctx, "a"); err == nil {
		t.Fatal("a key the IdP removed still verifies after the refresh")
	}
	if _, err := c.pqKey(ctx, "b"); err != nil {
		t.Fatal(err)
	}
}

func TestIAMJWKS_FirstCallersShareOneFetch(t *testing.T) {
	idp := newJWKSIdP(t)
	idp.delay = 100 * time.Millisecond
	idp.set(false, testAKP("a", testMLDSAKey(t).PublicKey()))
	c, _ := newJWKSCacheUnderTest(t, idp, 10*time.Minute)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.pqKey(context.Background(), "a"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := idp.count(); got != 1 {
		t.Fatalf("20 cold callers made %d fetches, want 1", got)
	}
}
