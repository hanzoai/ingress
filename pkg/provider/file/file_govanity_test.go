package file

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoVanityYAMLDecode(t *testing.T) {
	t.Parallel()

	yamlCfg := `
http:
  middlewares:
    go-vanity:
      goVanity:
        gitHost: git.hanzo.ai
        sourceHost: factory.hanzo.ai
        domains:
          hanzo.ai: hanzoai
          lux.network: luxfi
          zoo.ngo: zooai
          zap-proto.io: zap-proto
        orgs:
          lux.network:
            org: luxfi
            branch: main
            repoOverrides:
              sdk: go-sdk
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vanity.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(yamlCfg), 0o600))

	p := &Provider{}
	cfg, err := p.DecodeConfiguration(cfgPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.HTTP)
	require.Contains(t, cfg.HTTP.Middlewares, "go-vanity")

	gv := cfg.HTTP.Middlewares["go-vanity"].GoVanity
	require.NotNil(t, gv)
	assert.Equal(t, "git.hanzo.ai", gv.GitHost)
	assert.Equal(t, "factory.hanzo.ai", gv.SourceHost)
	assert.Equal(t, map[string]string{
		"hanzo.ai":     "hanzoai",
		"lux.network":  "luxfi",
		"zoo.ngo":      "zooai",
		"zap-proto.io": "zap-proto",
	}, gv.Domains)
	require.Contains(t, gv.Orgs, "lux.network")
	assert.Equal(t, "luxfi", gv.Orgs["lux.network"].Org)
	assert.Equal(t, "main", gv.Orgs["lux.network"].Branch)
	assert.Equal(t, "go-sdk", gv.Orgs["lux.network"].RepoOverrides["sdk"])
}
