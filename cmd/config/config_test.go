package config

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/provider/store"
)

type mem struct{ m map[string][]byte }

func (b *mem) List(context.Context) ([]store.Entry, int64, error) {
	var out []store.Entry
	for k, v := range b.m {
		out = append(out, store.Entry{Name: k, Content: v})
	}
	return out, 1, nil
}
func (b *mem) Watch(context.Context) <-chan struct{} { return nil }
func (b *mem) Put(_ context.Context, n string, c []byte) error {
	b.m[n] = c
	return nil
}
func (b *mem) Delete(_ context.Context, n string) error     { delete(b.m, n); return nil }
func (b *mem) Report(context.Context, string, []byte) error { return nil }
func (b *mem) Nodes(context.Context) (map[string][]byte, error) {
	return map[string][]byte{}, nil
}
func (b *mem) Close() error { return nil }

func frag(router string) string {
	return "http:\n  routers:\n    " + router + ": {rule: \"Host(`" + router + ".test`)\", service: s" + router + "}\n  services:\n    s" + router + ":\n      loadBalancer:\n        servers: [{url: \"http://127.0.0.1:1\"}]\n"
}

func do(t *testing.T, b store.Backend, in string, args ...string) (string, error) {
	var out bytes.Buffer
	err := dispatch(context.Background(), b, args, &out, strings.NewReader(in))
	return out.String(), err
}

func TestPutRejectsCollisionAndWritesNothing(t *testing.T) {
	b := &mem{m: map[string][]byte{"a": []byte(frag("a"))}}
	_, err := do(t, b, frag("a"), "put", "b", "-")
	require.Error(t, err)
	assert.NotContains(t, b.m, "b")

	_, err = do(t, b, frag("c"), "put", "c", "-")
	require.NoError(t, err)
	assert.Contains(t, b.m, "c")
}

func TestImportValidatesWholeSetBeforeFirstWrite(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(frag("x")), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "y.yaml"), []byte(frag("x")), 0o644))
	b := &mem{m: map[string][]byte{}}
	_, err := do(t, b, "", "import", dir)
	require.Error(t, err)
	assert.Empty(t, b.m)
}

func TestExportRoundTrip(t *testing.T) {
	b := &mem{m: map[string][]byte{"a": []byte(frag("a"))}}
	dir := t.TempDir()
	_, err := do(t, b, "", "export", dir)
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.NoError(t, err)
	assert.Equal(t, frag("a"), string(got))
}
