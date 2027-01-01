package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

func readBuildConfig(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildCompilerPins(t *testing.T) {
	for _, name := range []string{"build", "release"} {
		t.Run(name, func(t *testing.T) {
			config := readBuildConfig(t, ".github/workflows/"+name+".yml")
			if strings.Contains(config, "go-version-file:") || strings.Count(config, "go-version: '1.27.5'") != 1 {
				t.Error("build compiler must be exactly Go 1.27.5 independently of the library floor")
			}
			job := config[strings.Index(config, "jobs:"):]
			steps := strings.Index(job, "    steps:")
			if steps < 0 || !strings.Contains(job[:steps], "    env:\n      GOTOOLCHAIN: local\n") {
				t.Error("job must disable automatic toolchain switching")
			}
			check := strings.Index(config, "run: go run ./scripts/check-build-toolchain.go")
			next := "- name: Test"
			if name == "release" {
				next = "- name: Install authenticated wfctl"
			}
			setup, first := strings.Index(config, "uses: actions/setup-go@"), strings.Index(config, next)
			if setup < 0 || check <= setup || first <= check {
				t.Error("compiler check must precede public build steps")
			}
		})
	}
	mod := readBuildConfig(t, "go.mod")
	if !strings.Contains(mod, "\ngo 1.27.2\n") || strings.Contains(mod, "\ntoolchain ") {
		t.Error("library minimum must be Go 1.27.2 without automatic toolchain selection")
	}
}

func TestBuiltArtifactCompilerGuards(t *testing.T) {
	config := readBuildConfig(t, ".github/workflows/build.yml")
	guard := "go run ./scripts/check-build-toolchain.go ./workflow-plugin-compute"
	direct := strings.Index(config, "-o workflow-plugin-compute ./cmd/workflow-plugin-compute")
	first := strings.Index(config, guard)
	consumer := strings.Index(config, "plugin_dir=\"$(mktemp -d)\"")
	if direct < 0 || first < direct || first > consumer {
		t.Error("direct artifact must be checked before plugin execution")
	}
	wfctl := strings.Index(config, "wfctl build --config workflow.yaml --no-push --tag ci")
	last := strings.LastIndex(config, guard)
	if wfctl < 0 || last < wfctl || first == last {
		t.Error("wfctl artifact must be checked after its build")
	}
}

func TestReleaseArtifactCompilerGuards(t *testing.T) {
	config := readBuildConfig(t, ".goreleaser.yaml")
	if !strings.Contains(config, "env:\n  - GOTOOLCHAIN=local\n") {
		t.Error("release hooks and builds must disable automatic toolchain switching")
	}
	if !strings.Contains(config, "before:\n  hooks:\n    - go run ./scripts/check-build-toolchain.go\n    - go mod tidy") {
		t.Error("release compiler check must run before tidy/build")
	}
	if !strings.Contains(config, "    hooks:\n      post:\n        - cmd: 'env GOOS= GOARCH= go run ./scripts/check-build-toolchain.go \"{{ .Path }}\"'\n          output: true\n") {
		t.Error("each release artifact must be checked by a native host checker before publication")
	}
}

func TestPublicComputeCompilerSelection(t *testing.T) {
	for _, workflow := range []string{"build", "release"} {
		config := readBuildConfig(t, ".github/workflows/"+workflow+".yml")
		if strings.Count(config, "GOTOOLCHAIN:") != 1 || !strings.Contains(config, "GOTOOLCHAIN: local\n") {
			t.Error("public commands must inherit pinned local compiler without overrides")
		}
		// Isolated env -i bootstrap may explicitly repeat the same local policy.
		// No shell assignment can select a different toolchain.
		for _, occurrence := range strings.Split(config, "GOTOOLCHAIN=")[1:] {
			if !strings.HasPrefix(occurrence, "local ") && !strings.HasPrefix(occurrence, "local\n") {
				t.Error("public commands must not override the local toolchain policy")
			}
		}
		for _, setting := range []string{
			"GOAUTH: 'off'",
			"GOENV: 'off'",
			"GOPROXY: https://proxy.golang.org",
			"GOSUMDB: sum.golang.org",
			"GOVCS: '*:off'",
			"GOPRIVATE: ''",
			"GONOPROXY: ''",
			"GONOSUMDB: ''",
			"persist-credentials: false",
		} {
			if !strings.Contains(config, setting) {
				t.Errorf("missing public dependency setting %q", setting)
			}
		}
		for _, forbidden := range []string{
			"Configure private Go modules",
			"repository: GoCodeAlone/workflow-compute",
			"working-directory: workflow-compute",
			"check-workflow-compute-alignment.sh",
		} {
			if strings.Contains(config, forbidden) {
				t.Errorf("public compiler depends on private source: %q", forbidden)
			}
		}
	}
	config := readBuildConfig(t, ".github/workflows/build.yml")
	start := strings.Index(config, "      - name: Verify projectless agent setup CLI")
	if start < 0 {
		t.Fatal("missing public setup CLI qualification")
	}
	step := config[start:]
	end := strings.Index(step[1:], "\n      - ")
	if end >= 0 {
		step = step[:end+2]
	}
	// The public CLI still proves the rendered contract and secret redaction.
	// The private host owner independently executes its actual setup CLI.
	for _, marker := range []string{
		"wfctl plugin run --plugin-dir",
		"compute agent setup",
		"--runtime managed-containerd",
		"--runtime auto",
		"dry-run output leaked setup secret material",
		"runtime_selection",
		"ManagedRuntimeBundleInstaller",
		"agent_setup_command",
		"dry-run command recursively targets wfctl plugin run",
	} {
		if !strings.Contains(step, marker) {
			t.Errorf("missing public setup contract assertion %q", marker)
		}
	}
}

func TestQualificationLockAnchors(t *testing.T) {
	want := map[string]string{}
	for _, name := range []string{"go.mod", "go.sum"} {
		want[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(readBuildConfig(t, name))))
	}
	for _, workflow := range []string{"archive-qualification", "tag-qualification"} {
		t.Run(workflow, func(t *testing.T) {
			config := readBuildConfig(t, ".github/workflows/"+workflow+".yml")
			blocks := strings.Split(config, "\n          sha256sum --check --strict <<'INPUTS'\n")[1:]
			if len(blocks) != 2 {
				t.Fatalf("expected pre-build and post-build input checksum lists, got %d", len(blocks))
			}
			for i, block := range blocks {
				rows, _, ok := strings.Cut(block, "\n          INPUTS\n")
				if !ok {
					t.Fatalf("checksum list %d has no terminator", i+1)
				}
				seen := map[string]int{}
				for _, row := range strings.Split(rows, "\n") {
					fields := strings.Fields(row)
					if len(fields) != 2 {
						t.Fatalf("malformed checksum row in list %d", i+1)
					}
					if expected, ok := want[fields[1]]; ok {
						seen[fields[1]]++
						if fields[0] != expected {
							t.Errorf("checksum list %d: stale %s anchor", i+1, fields[1])
						}
					}
				}
				for name := range want {
					if seen[name] != 1 {
						t.Errorf("checksum list %d: expected one %s anchor, got %d", i+1, name, seen[name])
					}
				}
			}
		})
	}
}
