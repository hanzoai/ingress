#!/bin/sh
# The test gate and both builders use the same public, checksum-pinned sources.
set -eu
work=$(mktemp -d)
trap 'rm -f "$work/pins.mod" "$work/pins.sum"; rmdir "$work"' EXIT
cp go.mod "$work/pins.mod"
cp go.sum "$work/pins.sum"
vanity='hanzo.ai/*,zap-proto.io/*'
# Public Lux pins match the Go checksum log. Direct Git may synthesize a different go.mod.
factory='github.com/hanzoai/*,github.com/hanzozt/*,github.com/hanzokv/*'
private="$vanity,$factory,github.com/hanzo-inc/*,github.com/hanzo-ds/*"
kv_url='https://factory.hanzo.ai/hanzoai/kv-go'
kv10_url='https://factory.hanzo.ai/hanzoai/kv'
forge_tok="${HANZO_API_TOKEN:-${GIT_AUTH_TOKEN:-${PACKAGE_TOKEN:-${GITHUB_TOKEN:-}}}}"
if [ -z "$forge_tok" ] && [ -s /run/secrets/GIT_AUTH_TOKEN ]; then
    forge_tok=$(cat /run/secrets/GIT_AUTH_TOKEN)
elif [ -z "$forge_tok" ] && [ -s /run/secrets/package_token ]; then
    forge_tok=$(cat /run/secrets/package_token)
fi
if [ -n "$forge_tok" ]; then
    kv_url="https://x:${forge_tok}@git.hanzo.ai/hanzoai/kv-go"
    kv10_url="https://x:${forge_tok}@git.hanzo.ai/hanzoai/kv"
fi
# Do not inherit CI auth headers, Git URL rewrites, netrc or proxy fallbacks.
modules() {
    timeout -k 10 300 env -i PATH="$PATH" HOME=/nonexistent GOPATH="${GOPATH:-$HOME/go}" \
        GOMODCACHE="${GOMODCACHE:-${GOPATH:-$HOME/go}/pkg/mod}" \
        GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" GOENV=off GOWORK=off GOAUTH=off \
        GOMAXPROCS=2 GOSUMDB=sum.golang.org GONOSUMDB="$private" \
        GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_ALLOW_PROTOCOL=https GIT_CONFIG_COUNT=6 \
        GIT_CONFIG_KEY_0=url.https://factory.hanzo.ai/hanzoai/.insteadOf \
        GIT_CONFIG_VALUE_0=https://github.com/hanzoai/ \
        GIT_CONFIG_KEY_1=url.https://factory.hanzo.ai/hanzozt/.insteadOf \
        GIT_CONFIG_VALUE_1=https://github.com/hanzozt/ \
        GIT_CONFIG_KEY_2="url.${kv_url}.git.insteadOf" \
        GIT_CONFIG_VALUE_2=https://github.com/hanzokv/go.git \
        GIT_CONFIG_KEY_3="url.${kv_url}.insteadOf" \
        GIT_CONFIG_VALUE_3=https://github.com/hanzokv/go \
        GIT_CONFIG_KEY_4="url.${kv10_url}.git.insteadOf" \
        GIT_CONFIG_VALUE_4=https://git.hanzo.ai/hanzoai/kv.git \
        GIT_CONFIG_KEY_5="url.${kv10_url}.insteadOf" \
        GIT_CONFIG_VALUE_5=https://git.hanzo.ai/hanzoai/kv "$@"
    cmp -s go.mod "$work/pins.mod" && cmp -s go.sum "$work/pins.sum" || {
        echo 'module graph changed during download' >&2
        exit 1
    }
}

# Exclude the local ingress extension. Download vanity modules by exact
# version before Go can try a vanity Git path and synthesize a go.mod.
set -f
pins=$(awk '$1=="require" {sub(/^require[[:space:]]+/, "")}
    $1 ~ /^(hanzo[.]ai|zap-proto[.]io)\// && $2 ~ /^v/ && $1 != "hanzo.ai/ingress/dynamic/ext" && $1 != "hanzo.ai/kv/v10" {print $1 "@" $2}' go.mod)
[ -n "$pins" ] || { echo 'missing pinned vanity modules' >&2; exit 1; }
# shellcheck disable=SC2086
modules GOPROXY=https://pkg.hanzo.ai/v1/packages/hanzoai/go GONOPROXY=none 'GOVCS=*:off' \
    go mod download -modfile="$work/pins.mod" $pins
modules GOPROXY=https://proxy.golang.org GONOPROXY="$private" \
    'GOVCS=github.com/hanzoai:git,github.com/hanzozt:git,github.com/hanzokv:git,hanzo.ai/kv:git,*:off' \
    go mod download -modfile="$work/pins.mod"
modules GOPROXY=off GONOPROXY=none 'GOVCS=*:off' go mod verify -modfile="$work/pins.mod"
