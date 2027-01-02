#!/bin/sh
# Offline contract test. A fake go records only the intended routing decisions.
set -eu
root=$PWD
dir=$(mktemp -d)
trap 'rm -f "$dir/go" "$dir/go.mod" "$dir/go.sum" "$dir/calls" "$dir/mutate"; rmdir "$dir"' EXIT
cd "$dir"
cat >go.mod <<'MOD'
module example.invalid/app
require (
    hanzo.ai/ingress/dynamic/ext v0.0.0-00010101000000-000000000000
    hanzo.ai/kv v1.0.0
    hanzo.ai/status v1.0.0
    example.org/external v1.0.0
    lux.network/lens v0.2.4
)
require zap-proto.io/go v1.0.0
replace hanzo.ai/ingress/dynamic/ext => ./local
MOD
: >go.sum
cat >go <<'MOCK'
#!/bin/sh
set -eu
test "$HOME" = /nonexistent
test "$GOAUTH" = off && test "$GOSUMDB" = sum.golang.org || exit 1
test -z "${GIT_CONFIG_PARAMETERS:-}${CI_SENTINEL:-}" || exit 1
test "$GIT_CONFIG_GLOBAL" = /dev/null && test "$GIT_TERMINAL_PROMPT" = 0 || exit 1
test "$1" = mod
pins=${3#-modfile=}
test -f "$pins"
printf '%s\n' "$2" >>calls
case "$GOPROXY:$2" in
    https://pkg.hanzo.ai/v1/packages/hanzoai/go:download)
        test "$GONOPROXY" = none && test "$GOVCS" = '*:off' || exit 1
        shift 3
        test "$*" = 'hanzo.ai/status@v1.0.0 zap-proto.io/go@v1.0.0'
        if test -f mutate; then echo changed >>"${pins%.mod}.sum"; fi
        ;;
    https://proxy.golang.org:download)
        test "$GONOPROXY" = "$GONOSUMDB"
        test "$GOVCS" = "github.com/hanzoai:git,github.com/hanzozt:git,github.com/hanzokv:git,hanzo.ai/kv:git,*:off"
        test "$GONOPROXY" = "hanzo.ai/*,zap-proto.io/*,github.com/hanzoai/*,github.com/hanzozt/*,github.com/hanzokv/*,github.com/hanzo-inc/*,github.com/hanzo-ds/*"
        test "$#" = 3
        ;;
    off:verify) test "$GONOPROXY" = none ;;
    *) exit 1 ;;
esac
MOCK
chmod 700 go
export PATH="$dir:$PATH" CI_SENTINEL=present GIT_CONFIG_PARAMETERS=unexpected
sh "$root/scripts/download-modules.sh"
test "$(cat calls)" = "$(printf 'download\ndownload\nverify')"
: >calls
: >mutate
if sh "$root/scripts/download-modules.sh" 2>/dev/null; then exit 1; fi
test "$(cat calls)" = download
test ! -s go.sum
