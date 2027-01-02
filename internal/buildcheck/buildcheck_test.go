// Copyright © 2026 Hanzo AI. MIT License.

package buildcheck

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func init() {
	if filepath.Base(os.Args[0]) != "go" {
		return
	}
	os.Exit(runFakeGo(os.Args[1:]))
}

func runFakeGo(args []string) int {
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(os.Stderr, "fake go: "+format+"\n", a...)
		return 1
	}

	if got := os.Getenv("HOME"); got != "/nonexistent" {
		return fail("HOME = %q, want /nonexistent", got)
	}
	if got := os.Getenv("GOAUTH"); got != "off" {
		return fail("GOAUTH = %q, want off", got)
	}
	if got := os.Getenv("GOSUMDB"); got != "sum.golang.org" {
		return fail("GOSUMDB = %q, want sum.golang.org", got)
	}
	if got := os.Getenv("GIT_CONFIG_PARAMETERS"); got != "" {
		return fail("GIT_CONFIG_PARAMETERS = %q, want empty", got)
	}
	if got := os.Getenv("CI_SENTINEL"); got != "" {
		return fail("CI_SENTINEL = %q, want empty", got)
	}
	if got := os.Getenv("GIT_CONFIG_GLOBAL"); got != "/dev/null" {
		return fail("GIT_CONFIG_GLOBAL = %q, want /dev/null", got)
	}
	if got := os.Getenv("GIT_TERMINAL_PROMPT"); got != "0" {
		return fail("GIT_TERMINAL_PROMPT = %q, want 0", got)
	}
	if got := os.Getenv("GIT_ALLOW_PROTOCOL"); got != "https" {
		return fail("GIT_ALLOW_PROTOCOL = %q, want https", got)
	}
	if got := os.Getenv("GIT_CONFIG_COUNT"); got != "4" {
		return fail("GIT_CONFIG_COUNT = %q, want 4", got)
	}

	wantGitValues := []string{
		"https://github.com/hanzoai/",
		"https://github.com/hanzozt/",
		"https://git.hanzo.ai/hanzoai/kv.git",
		"https://git.hanzo.ai/hanzoai/kv",
	}
	for i, wantVal := range wantGitValues {
		keyEnv := fmt.Sprintf("GIT_CONFIG_KEY_%d", i)
		valEnv := fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)
		if strings.Contains(os.Getenv(keyEnv), "hanzokv") {
			return fail("%s = %q must not reference hanzokv", keyEnv, os.Getenv(keyEnv))
		}
		if got := os.Getenv(valEnv); got != wantVal {
			return fail("%s = %q, want %q", valEnv, got, wantVal)
		}
	}

	if len(args) < 3 || args[0] != "mod" {
		return fail("unexpected args: %v", args)
	}
	pins, ok := strings.CutPrefix(args[2], "-modfile=")
	if !ok || pins == "" {
		return fail("args[2] = %q, want -modfile=<path>", args[2])
	}
	if _, err := os.Stat(pins); err != nil {
		return fail("stat modfile %q: %v", pins, err)
	}

	subcmd := args[1]
	f, err := os.OpenFile("calls", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fail("open calls: %v", err)
	}
	_, writeErr := fmt.Fprintln(f, subcmd)
	closeErr := f.Close()
	if writeErr != nil {
		return fail("write calls: %v", writeErr)
	}
	if closeErr != nil {
		return fail("close calls: %v", closeErr)
	}

	goproxy := os.Getenv("GOPROXY")
	gonoproxy := os.Getenv("GONOPROXY")
	gonosumdb := os.Getenv("GONOSUMDB")
	govcs := os.Getenv("GOVCS")

	switch goproxy + ":" + subcmd {
	case "https://pkg.hanzo.ai/v1/packages/hanzoai/go:download":
		if gonoproxy != "none" || govcs != "*:off" {
			return fail("vanity pass: GONOPROXY=%q GOVCS=%q", gonoproxy, govcs)
		}
		const wantPins = "hanzo.ai/status@v1.0.0 zap-proto.io/go@v1.0.0"
		if got := strings.Join(args[3:], " "); got != wantPins {
			return fail("vanity pins = %q, want %q", got, wantPins)
		}
		if _, err := os.Stat("mutate"); err == nil {
			sumPath := strings.TrimSuffix(pins, ".mod") + ".sum"
			sf, err := os.OpenFile(sumPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return fail("open sum %q: %v", sumPath, err)
			}
			_, wErr := fmt.Fprintln(sf, "changed")
			cErr := sf.Close()
			if wErr != nil || cErr != nil {
				return fail("mutate sum: write=%v close=%v", wErr, cErr)
			}
		}
	case "https://proxy.golang.org:download":
		const wantPrivate = "hanzo.ai/*,zap-proto.io/*,github.com/hanzoai/*,github.com/hanzozt/*,github.com/hanzo-inc/*,github.com/hanzo-ds/*"
		const wantGOVCS = "github.com/hanzoai:git,github.com/hanzozt:git,hanzo.ai/kv:git,*:off"
		if gonoproxy != gonosumdb {
			return fail("GONOPROXY=%q != GONOSUMDB=%q", gonoproxy, gonosumdb)
		}
		if gonoproxy != wantPrivate {
			return fail("GONOPROXY = %q, want %q", gonoproxy, wantPrivate)
		}
		if govcs != wantGOVCS {
			return fail("GOVCS = %q, want %q", govcs, wantGOVCS)
		}
		if len(args) != 3 {
			return fail("proxy pass args = %v, want 3 args", args)
		}
	case "off:verify":
		if gonoproxy != "none" || govcs != "*:off" {
			return fail("verify pass: GONOPROXY=%q GOVCS=%q", gonoproxy, govcs)
		}
		if len(args) != 3 {
			return fail("verify pass args = %v, want 3 args", args)
		}
	default:
		return fail("unexpected GOPROXY:subcmd = %q:%q", goproxy, subcmd)
	}

	return 0
}

func repoRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected go.mod in %s: %v", root, err)
	}
	return root
}

func buildTestEnv(binDir string) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "PATH", "CI_SENTINEL", "GIT_CONFIG_PARAMETERS":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"CI_SENTINEL=present",
		"GIT_CONFIG_PARAMETERS=unexpected",
	)
	return env
}

// TestDownloadModulesContract exercises scripts/download-modules.sh offline with
// a pure-Go fake go binary so routing, isolation, and pin-immutability invariants
// are verified natively by go test.
func TestDownloadModulesContract(t *testing.T) {
	root := repoRoot(t)
	scriptPath := filepath.Join(root, "scripts", "download-modules.sh")

	dir := t.TempDir()
	const sampleGoMod = `module example.invalid/app
require (
    hanzo.ai/ingress/dynamic/ext v0.0.0-00010101000000-000000000000
    hanzo.ai/kv v1.0.0
    hanzo.ai/status v1.0.0
    example.org/external v1.0.0
    lux.network/lens v0.2.4
)
require zap-proto.io/go v1.0.0
replace hanzo.ai/ingress/dynamic/ext => ./local
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(sampleGoMod), 0o600); err != nil {
		t.Fatalf("write sample go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), nil, 0o600); err != nil {
		t.Fatalf("write sample go.sum: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}
	if err := os.Symlink(exePath, filepath.Join(dir, "go")); err != nil {
		t.Fatalf("symlink fake go: %v", err)
	}

	runScript := func() ([]byte, error) {
		cmd := exec.Command("sh", scriptPath)
		cmd.Dir = dir
		cmd.Env = buildTestEnv(dir)
		return cmd.CombinedOutput()
	}

	out, err := runScript()
	if err != nil {
		t.Fatalf("download-modules.sh failed: %v\noutput:\n%s", err, out)
	}
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil {
		t.Fatalf("read calls: %v", err)
	}
	if got, want := string(calls), "download\ndownload\nverify\n"; got != want {
		t.Fatalf("calls = %q, want %q", got, want)
	}

	// Mutation guard: if go mod download mutates the temporary pin files,
	// download-modules.sh must fail immediately and leave workspace go.sum untouched.
	if err := os.WriteFile(filepath.Join(dir, "calls"), nil, 0o600); err != nil {
		t.Fatalf("reset calls: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mutate"), nil, 0o600); err != nil {
		t.Fatalf("write mutate marker: %v", err)
	}
	if out, err := runScript(); err == nil {
		t.Fatalf("expected download-modules.sh to fail on mutated pins, got exit 0:\n%s", out)
	}
	calls, err = os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil {
		t.Fatalf("read calls after mutate: %v", err)
	}
	if got, want := string(calls), "download\n"; got != want {
		t.Fatalf("calls after mutate = %q, want %q", got, want)
	}
	goSum, err := os.ReadFile(filepath.Join(dir, "go.sum"))
	if err != nil {
		t.Fatalf("read go.sum after mutate: %v", err)
	}
	if len(goSum) != 0 {
		t.Fatalf("go.sum was mutated: %q", string(goSum))
	}
}

// TestBuildContracts verifies Dockerfile, go.mod, go.sum, hanzo.yml, and
// ensures legacy shell scripts do not return.
func TestBuildContracts(t *testing.T) {
	root := repoRoot(t)

	goModBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goMod := string(goModBytes)

	goVerMatch := regexp.MustCompile(`(?m)^go\s+(\d+\.\d+(?:\.\d+)?)$`).FindStringSubmatch(goMod)
	if len(goVerMatch) != 2 {
		t.Fatal("go.mod missing go version directive")
	}
	goVer := goVerMatch[1]

	t.Run("go_mod_and_sum", func(t *testing.T) {
		if strings.Contains(goMod, "hanzokv") {
			t.Error("go.mod must not reference retired hanzokv module")
		}
		if !strings.Contains(goMod, "hanzo.ai/kv ") {
			t.Error("go.mod must require hanzo.ai/kv")
		}

		goSumBytes, err := os.ReadFile(filepath.Join(root, "go.sum"))
		if err != nil {
			t.Fatalf("read go.sum: %v", err)
		}
		if strings.Contains(string(goSumBytes), "github.com/hanzokv/") {
			t.Error("go.sum must not contain stale github.com/hanzokv entries")
		}
	})

	t.Run("dockerfile", func(t *testing.T) {
		dockerfileBytes, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
		if err != nil {
			t.Fatalf("read Dockerfile: %v", err)
		}
		dockerfile := string(dockerfileBytes)

		wantBuilder := "golang:" + goVer + "-alpine"
		if !strings.Contains(dockerfile, wantBuilder) {
			t.Errorf("Dockerfile builder must match go.mod (%s)", wantBuilder)
		}
		if !strings.Contains(dockerfile, "FROM scratch") {
			t.Error("Dockerfile runtime stage must use FROM scratch")
		}
		for _, forbidden := range []string{"hanzokv", ":9182", ":9801", ":18901", "svc.cluster.local", "script/"} {
			if strings.Contains(dockerfile, forbidden) {
				t.Errorf("Dockerfile must not reference %q", forbidden)
			}
		}
	})

	t.Run("hanzo_yml", func(t *testing.T) {
		hanzoYMLBytes, err := os.ReadFile(filepath.Join(root, "hanzo.yml"))
		if err != nil {
			t.Fatalf("read hanzo.yml: %v", err)
		}
		hanzoYML := string(hanzoYMLBytes)

		if !strings.Contains(hanzoYML, "./internal/buildcheck/...") {
			t.Error("hanzo.yml must execute ./internal/buildcheck/...")
		}
		for _, forbidden := range []string{"test-download-modules.sh", "script/", "hanzokv", ":9182", ":9801", ":18901", "svc.cluster.local"} {
			if strings.Contains(hanzoYML, forbidden) {
				t.Errorf("hanzo.yml must not reference %q", forbidden)
			}
		}
	})

	t.Run("no_legacy_shell_scripts", func(t *testing.T) {
		var scripts []string
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "vendor", "dist", "site":
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), ".sh") {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				scripts = append(scripts, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk repo: %v", err)
		}
		if len(scripts) != 1 || scripts[0] != "scripts/download-modules.sh" {
			t.Fatalf("shell scripts in repo = %v, want only [scripts/download-modules.sh]", scripts)
		}
	})
}
