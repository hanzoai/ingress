package v1alpha1

import (
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

// TestMiddlewareSpecGoVanityDeepCopy proves the CRD Middleware spec carries
// goVanity and deep-copies its domain/org/override maps independently.
func TestMiddlewareSpecGoVanityDeepCopy(t *testing.T) {
	in := &MiddlewareSpec{
		GoVanity: &dynamic.GoVanity{
			GitHost:       "git.hanzo.ai",
			SourceHost:    "factory.hanzo.ai",
			DefaultBranch: "main",
			Domains: map[string]string{
				"hanzo.ai": "hanzoai",
			},
			RepoOverrides: map[string]string{
				"sdk": "go-sdk",
			},
			Orgs: map[string]dynamic.GoVanityOrg{
				"lux.network": {
					Org:           "luxfi",
					RepoOverrides: map[string]string{"cli": "lux-cli"},
				},
			},
		},
	}

	out := in.DeepCopy()

	if out.GoVanity == nil {
		t.Fatal("GoVanity dropped by DeepCopy")
	}
	if out.GoVanity == in.GoVanity {
		t.Fatal("GoVanity not deep-copied (shared pointer)")
	}
	if out.GoVanity.GitHost != "git.hanzo.ai" || out.GoVanity.Domains["hanzo.ai"] != "hanzoai" {
		t.Fatalf("GoVanity values not copied: %+v", out.GoVanity)
	}

	out.GoVanity.Domains["hanzo.ai"] = "changed"
	out.GoVanity.RepoOverrides["sdk"] = "changed"
	out.GoVanity.Orgs["lux.network"].RepoOverrides["cli"] = "changed"
	if in.GoVanity.Domains["hanzo.ai"] == "changed" {
		t.Fatal("Domains map is aliased between original and copy")
	}
	if in.GoVanity.RepoOverrides["sdk"] == "changed" {
		t.Fatal("RepoOverrides map is aliased between original and copy")
	}
	if in.GoVanity.Orgs["lux.network"].RepoOverrides["cli"] == "changed" {
		t.Fatal("Orgs RepoOverrides map is aliased between original and copy")
	}
}
