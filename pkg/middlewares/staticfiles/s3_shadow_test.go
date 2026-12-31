//go:build shadow

// Shadow proof: drives the REAL Pure-PQ ZAP (:18901) object-store origin
// against a real Hanzo S3 server serving a real static bundle. Run with:
//
//	S3_ENDPOINT=zap+pq://127.0.0.1:18901 \
//	AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
//	S3_ZAP_TLS_DIR=/certs/hanzo-pq-zap \
//	BUNDLE_DIR=/path/to/out \
//	go test -tags shadow -run TestShadow -v ./pkg/middlewares/staticfiles/
package staticfiles

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
	zap "zap-proto.io/go"
)

const shadowBucket = "cdn"
const shadowPrefix = "cd"

const (
	zapS3PutObjectOrdinal  uint32 = 2
	zapS3MakeBucketOrdinal uint32 = 4
)

func shadowUpload(t *testing.T, bundle string) {
	t.Helper()
	ep := firstNonEmptyEnv("S3_ZAP_ENDPOINT", "S3_ZAP_ADDR", "S3_ENDPOINT")
	target, err := parseS3ZAPEndpoint(ep)
	if err != nil {
		t.Fatalf("parseS3ZAPEndpoint: %v", err)
	}
	cli, err := zapS3ClientFor(target, os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"))
	if err != nil {
		t.Fatalf("zapS3ClientFor: %v", err)
	}
	ctx := context.Background()
	mb := zap.NewBuilder(len(shadowBucket) + 64)
	mob := mb.StartObject(16)
	mob.SetText(0, shadowBucket)
	mob.SetText(8, "us-east-1")
	mob.FinishAsRoot()
	_, _ = cli.call(ctx, zapS3MakeBucketOrdinal, "MakeBucket", mb.Finish())

	n := 0
	err = filepath.WalkDir(bundle, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(bundle, p)
		key := shadowPrefix + "/" + filepath.ToSlash(rel)
		pb := zap.NewBuilder(len(shadowBucket) + len(key) + len(data) + 128)
		pob := pb.StartObject(64)
		pob.SetText(0, shadowBucket)
		pob.SetText(8, key)
		pob.SetBytes(16, data)
		pob.FinishAsRoot()
		if _, err := cli.call(ctx, zapS3PutObjectOrdinal, "PutObject", pb.Finish()); err != nil {
			return err
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	t.Logf("uploaded %d objects to s3://%s/%s/ over Pure-PQ ZAP", n, shadowBucket, shadowPrefix)
}

func shadowServer(t *testing.T, spa bool) *httptest.Server {
	t.Helper()
	h, err := New(context.Background(), http.NotFoundHandler(),
		dynamic.StaticFiles{Root: "s3://" + shadowBucket + "/" + shadowPrefix, SPAMode: spa}, "shadow")
	if err != nil {
		t.Fatalf("New (Pure-PQ ZAP store): %v", err)
	}
	return httptest.NewServer(h)
}

func TestShadowServesRealBundleFromS3(t *testing.T) {
	bundle := os.Getenv("BUNDLE_DIR")
	if bundle == "" {
		t.Skip("set BUNDLE_DIR to a real static export")
	}
	shadowUpload(t, bundle)

	indexBytes, err := os.ReadFile(filepath.Join(bundle, "index.html"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}

	srv := shadowServer(t, true)
	defer srv.Close()
	c := srv.Client()

	resp, err := c.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != len(indexBytes) {
		t.Fatalf("root: status=%d len=%d want len=%d", resp.StatusCode, len(body), len(indexBytes))
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("root content-type=%q", resp.Header.Get("Content-Type"))
	}

	resp2, _ := c.Get(srv.URL + "/applications/deploy/xyz")
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || len(body2) != len(indexBytes) {
		t.Fatalf("spa deep route: status=%d len=%d", resp2.StatusCode, len(body2))
	}

	var asset string
	_ = filepath.WalkDir(bundle, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && asset == "" && strings.HasSuffix(p, ".js") {
			rel, _ := filepath.Rel(bundle, p)
			asset = "/" + filepath.ToSlash(rel)
		}
		return nil
	})
	if asset != "" {
		want, _ := os.ReadFile(filepath.Join(bundle, filepath.FromSlash(asset)))
		resp3, _ := c.Get(srv.URL + asset)
		body3, _ := io.ReadAll(resp3.Body)
		resp3.Body.Close()
		if resp3.StatusCode != http.StatusOK || len(body3) != len(want) {
			t.Fatalf("asset %s: status=%d len=%d want=%d", asset, resp3.StatusCode, len(body3), len(want))
		}
	}

	nsrv := shadowServer(t, false)
	defer nsrv.Close()
	resp4, _ := nsrv.Client().Get(nsrv.URL + "/definitely/missing/asset.js")
	resp4.Body.Close()
	if resp4.StatusCode != http.StatusNotFound {
		t.Fatalf("non-spa missing asset: status=%d want 404", resp4.StatusCode)
	}
}
