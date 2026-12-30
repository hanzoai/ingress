package v1alpha1

import (
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

// TestMiddlewareSpecStaticFilesDeepCopy proves the CRD Middleware spec carries
// staticFiles (with the S3-origin and HostLookup fields) and deep-copies it
// independently, so a staticFiles Middleware CR survives the informer cache
// round-trip instead of being silently dropped.
func TestMiddlewareSpecStaticFilesDeepCopy(t *testing.T) {
	in := &MiddlewareSpec{
		StaticFiles: &dynamic.StaticFiles{
			Root:         "s3://hanzo-sites",
			HostLookup:   true,
			HostManifest: "_sites.json",
			HostAliases:  map[string]string{"www.7stars.dev": "7stars.dev"},
			HostCacheTTL: ptypes.Duration(30 * time.Second),
			SPAMode:      true,
			SPAIndex:     "index.html",
			IndexFiles:   []string{"index.html"},
			CacheControl: map[string]string{".js": "max-age=31536000, immutable"},
		},
	}

	out := in.DeepCopy()

	if out.StaticFiles == nil {
		t.Fatal("StaticFiles dropped by DeepCopy")
	}
	if out.StaticFiles == in.StaticFiles {
		t.Fatal("StaticFiles not deep-copied (shared pointer)")
	}
	if out.StaticFiles.Root != "s3://hanzo-sites" || !out.StaticFiles.SPAMode ||
		!out.StaticFiles.HostLookup || out.StaticFiles.HostManifest != "_sites.json" ||
		out.StaticFiles.HostCacheTTL != ptypes.Duration(30*time.Second) {
		t.Fatalf("StaticFiles values not copied: %+v", out.StaticFiles)
	}

	// A mutation of the copy must not reach the original — the maps/slices were
	// deep-copied, not aliased.
	out.StaticFiles.CacheControl[".js"] = "changed"
	if in.StaticFiles.CacheControl[".js"] == "changed" {
		t.Fatal("CacheControl map is aliased between original and copy")
	}
	out.StaticFiles.HostAliases["www.7stars.dev"] = "changed"
	if in.StaticFiles.HostAliases["www.7stars.dev"] == "changed" {
		t.Fatal("HostAliases map is aliased between original and copy")
	}
}
