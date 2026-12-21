package staticfiles

import "testing"

func TestStaticCacheBytes(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		t.Setenv("INGRESS_STATIC_CACHE_MB", "")
		if got := staticCacheBytes(); got != 64<<20 {
			t.Fatalf("got %d, want %d", got, 64<<20)
		}
	})
	t.Run("configured", func(t *testing.T) {
		t.Setenv("INGRESS_STATIC_CACHE_MB", "128")
		if got := staticCacheBytes(); got != 128<<20 {
			t.Fatalf("got %d, want %d", got, 128<<20)
		}
	})
	t.Run("clamp_low", func(t *testing.T) {
		t.Setenv("INGRESS_STATIC_CACHE_MB", "2")
		if got := staticCacheBytes(); got != minCacheBytes {
			t.Fatalf("got %d, want %d", got, minCacheBytes)
		}
	})
	t.Run("clamp_high", func(t *testing.T) {
		t.Setenv("INGRESS_STATIC_CACHE_MB", "4096")
		if got := staticCacheBytes(); got != maxCacheBytes {
			t.Fatalf("got %d, want %d", got, maxCacheBytes)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		t.Setenv("INGRESS_STATIC_CACHE_MB", "bogus")
		if got := staticCacheBytes(); got != defaultCacheBytes {
			t.Fatalf("got %d, want %d", got, defaultCacheBytes)
		}
	})
}
