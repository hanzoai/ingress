package auth

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

var testB64 = base64.RawURLEncoding

func testMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// testAKP is the published form of an ML-DSA-65 verification key.
func testAKP(kid string, pk *mldsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": kid,
		"pub": testB64.EncodeToString(pk.Bytes()),
	}
}

// testSignMLDSA65 is the one fixture signer: pure ML-DSA-65 over the JWS signing
// input, empty context, header {"alg":"ML-DSA-65","kid":kid,"typ":"JWT"}. An
// empty kid omits the header.
func testSignMLDSA65(t *testing.T, sk *mldsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	h := map[string]string{"alg": "ML-DSA-65", "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	hdr, _ := json.Marshal(h)
	pay, _ := json.Marshal(claims)
	input := testB64.EncodeToString(hdr) + "." + testB64.EncodeToString(pay)
	sig, err := sk.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + testB64.EncodeToString(sig)
}

// testEdge stands up an IdP that publishes keys and an IAM edge in front of an
// upstream that answers 200; it reports the status a bearer gets.
func testEdge(t *testing.T, keys []map[string]any) (issuer string, status func(bearer string) int) {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(idp.Close)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mw, err := NewIAM(context.Background(), upstream, dynamic.IAMAuth{Issuer: idp.URL}, "iam-mldsa")
	if err != nil {
		t.Fatal(err)
	}
	return idp.URL, func(bearer string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.hanzo.ai/v1/x", nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		mw.ServeHTTP(rec, req)
		return rec.Code
	}
}

func testClaims(iss string) map[string]any {
	return map[string]any{"iss": iss, "sub": "u-1", "owner": "hanzo", "exp": time.Now().Add(time.Hour).Unix()}
}

func testRSAJWK(t *testing.T, kid string) (*rsa.PrivateKey, map[string]any) {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return rk, map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": testB64.EncodeToString(rk.N.Bytes()),
		"e": testB64.EncodeToString(big.NewInt(int64(rk.E)).Bytes()),
	}
}

func TestIAMAuth_MLDSA65_AcceptedAlongsideClassical(t *testing.T) {
	sk := testMLDSAKey(t)
	rk, rsaJWK := testRSAJWK(t, "rsa-1")
	iss, status := testEdge(t, []map[string]any{rsaJWK, testAKP("pq-1", sk.PublicKey())})

	pq := testSignMLDSA65(t, sk, "pq-1", testClaims(iss))
	if len(pq) <= 4096 {
		t.Fatalf("ML-DSA-65 token is %d bytes, expected over 4096", len(pq))
	}
	if got := status(pq); got != http.StatusOK {
		t.Fatalf("ML-DSA-65 bearer: status %d, want 200", got)
	}
	if got := status(testSignRS256(t, rk, "rsa-1", testClaims(iss))); got != http.StatusOK {
		t.Fatalf("classical RS256 bearer: status %d, want 200", got)
	}
}

func TestIAMAuth_MLDSA65_ForgeriesRefused(t *testing.T) {
	sk := testMLDSAKey(t)
	iss, status := testEdge(t, []map[string]any{testAKP("pq-1", sk.PublicKey())})
	good := testSignMLDSA65(t, sk, "pq-1", testClaims(iss))
	parts := strings.Split(good, ".")
	sig, _ := testB64.DecodeString(parts[2])
	if got := status(good); got != http.StatusOK {
		t.Fatalf("control: status %d, want 200", got)
	}

	hdr := func(alg, kid string) string {
		return testB64.EncodeToString([]byte(`{"alg":"` + alg + `","kid":"` + kid + `","typ":"JWT"}`))
	}
	ctxSig, err := sk.Sign(nil, []byte(parts[0]+"."+parts[1]), &mldsa.Options{Context: "x"})
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := json.Marshal(map[string]any{"iss": iss, "sub": "u-1", "owner": "admin", "exp": time.Now().Add(time.Hour).Unix()})
	other := testMLDSAKey(t)
	cases := map[string]string{
		"wrong key":         testSignMLDSA65(t, other, "pq-1", testClaims(iss)),
		"tampered payload":  parts[0] + "." + testB64.EncodeToString(forged) + "." + parts[2],
		"short signature":   parts[0] + "." + parts[1] + "." + testB64.EncodeToString(sig[:len(sig)-1]),
		"long signature":    parts[0] + "." + parts[1] + "." + testB64.EncodeToString(append(append([]byte{}, sig...), 0)),
		"empty signature":   parts[0] + "." + parts[1] + ".",
		"context signature": parts[0] + "." + parts[1] + "." + testB64.EncodeToString(ctxSig),
		"retired alg name":  hdr("MLDSA65", "pq-1") + "." + parts[1] + "." + parts[2],
		"alg none":          hdr("none", "pq-1") + "." + parts[1] + ".",
		"alg HS256":         hdr("HS256", "pq-1") + "." + parts[1] + "." + parts[2],
		"alg 44":            hdr("ML-DSA-44", "pq-1") + "." + parts[1] + "." + parts[2],
		"no kid":            testSignMLDSA65(t, sk, "", testClaims(iss)),
		"unknown kid":       testSignMLDSA65(t, sk, "pq-9", testClaims(iss)),
	}
	for name, tok := range cases {
		if got := status(tok); got != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}

// An RS256 token signed by a key the set does not publish, naming the ML-DSA-65
// kid, never verifies; nor does an ML-DSA-65 token naming the RSA kid.
func TestIAMAuth_MLDSA65_NoKeyConfusion(t *testing.T) {
	sk := testMLDSAKey(t)
	_, rsaJWK := testRSAJWK(t, "rsa-1")
	stranger, _ := testRSAJWK(t, "stranger")
	iss, status := testEdge(t, []map[string]any{rsaJWK, testAKP("pq-1", sk.PublicKey())})

	if got := status(testSignRS256(t, stranger, "pq-1", testClaims(iss))); got != http.StatusUnauthorized {
		t.Errorf("RS256 token naming the ML-DSA-65 kid: status %d, want 401", got)
	}
	if got := status(testSignMLDSA65(t, sk, "rsa-1", testClaims(iss))); got != http.StatusUnauthorized {
		t.Errorf("ML-DSA-65 token naming the RSA kid: status %d, want 401", got)
	}
}

// A JWK is a verification key only when it is an AKP key whose alg is exactly
// ML-DSA-65 and whose pub is a well-formed 1952-byte key; the rest of the set
// still verifies.
func TestIAMAuth_MLDSA65_JWKMutations_ResolveNoKey(t *testing.T) {
	sk := testMLDSAKey(t)
	good := testAKP("good", sk.PublicKey())
	pub := good["pub"].(string)
	entry := func(kid string, mut func(m map[string]any)) map[string]any {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		m["kid"] = kid
		mut(m)
		return m
	}
	bad := map[string]func(m map[string]any){
		"alg missing":  func(m map[string]any) { delete(m, "alg") },
		"alg old name": func(m map[string]any) { m["alg"] = "MLDSA65" },
		"alg 44":       func(m map[string]any) { m["alg"] = "ML-DSA-44" },
		"use enc":      func(m map[string]any) { m["use"] = "enc" },
		"kty OKP":      func(m map[string]any) { m["kty"] = "OKP" },
		"kty MLDSA x":  func(m map[string]any) { m["kty"] = "MLDSA"; m["x"] = pub; delete(m, "pub") },
		"pub short":    func(m map[string]any) { m["pub"] = pub[:len(pub)-4] },
		"pub padded":   func(m map[string]any) { m["pub"] = pub + "=" },
		"pub empty":    func(m map[string]any) { m["pub"] = "" },
	}
	keys := []map[string]any{good}
	for name, mut := range bad {
		keys = append(keys, entry(name, mut))
	}
	iss, status := testEdge(t, keys)
	if got := status(testSignMLDSA65(t, sk, "good", testClaims(iss))); got != http.StatusOK {
		t.Fatalf("good key: status %d, want 200", got)
	}
	for name := range bad {
		if got := status(testSignMLDSA65(t, sk, name, testClaims(iss))); got != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}
