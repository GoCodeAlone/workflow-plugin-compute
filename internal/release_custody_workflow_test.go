package internal

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// exactYAMLSection deliberately accepts only the repository's fixed block-style
// layout. The workflow's syntax is independently checked by actionlint; this
// helper never interprets a different YAML scalar, alias, or indentation.
func exactYAMLSection(text, header string, indent int) (string, error) {
	lines := strings.Split(text, "\n")
	start := -1
	for i, line := range lines {
		if line == header {
			if start != -1 {
				return "", fmt.Errorf("duplicate exact header %q", header)
			}
			start = i + 1
		}
	}
	if start == -1 {
		return "", fmt.Errorf("missing exact header %q", header)
	}
	end := start
	for end < len(lines) {
		line := lines[end]
		if strings.TrimSpace(line) != "" && len(line)-len(strings.TrimLeft(line, " ")) <= indent {
			break
		}
		end++
	}
	return strings.Join(lines[start:end], "\n"), nil
}

func exactReleaseShell(workflow, name string) (string, error) {
	jobs, err := exactYAMLSection(workflow, "jobs:", 0)
	if err != nil {
		return "", err
	}
	release, err := exactYAMLSection(jobs, "  release:", 2)
	if err != nil {
		return "", err
	}
	steps, err := exactYAMLSection(release, "    steps:", 4)
	if err != nil {
		return "", err
	}
	step, err := exactYAMLSection(steps, "      - name: "+name, 6)
	if err != nil {
		return "", err
	}
	runKeys := 0
	for _, line := range strings.Split(step, "\n") {
		if strings.HasPrefix(line, "        run:") {
			runKeys++
		}
	}
	if runKeys != 1 {
		return "", fmt.Errorf("expected exactly one run key in %q", name)
	}
	body, err := exactYAMLSection(step, "        run: |", 8)
	if err != nil {
		return "", err
	}
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		if line == "" {
			lines = append(lines, "")
			continue
		}
		if !strings.HasPrefix(line, "          ") {
			return "", fmt.Errorf("unexpected shell indentation in %q", name)
		}
		lines = append(lines, strings.TrimPrefix(line, "          "))
	}
	result := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if strings.TrimSpace(result) == "" {
		return "", fmt.Errorf("empty run block in %q", name)
	}
	return result + "\n", nil
}

func computeReleaseShell(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	body, err := exactReleaseShell(string(data), name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestReleaseCustodyExactShellExtraction(t *testing.T) {
	valid := "jobs:\n  release:\n    steps:\n      - name: Exact\n        run: |\n          echo first\n            echo nested\n      - name: Other\n        run: |\n          echo other\n  notify:\n    steps:\n      - name: Exact\n        run: |\n          echo wrong-job\n"
	got, err := exactReleaseShell(valid, "Exact")
	if err != nil || got != "echo first\n  echo nested\n" {
		t.Fatalf("exact block: %q %v", got, err)
	}
	for _, change := range []struct{ name, from, to string }{
		{"wrong-job-only", "      - name: Exact", "      - name: Renamed"},
		{"scalar-run", "        run: |", "        run: echo first"},
		{"empty-run", "          echo first\n            echo nested\n", ""},
		{"bad-indentation", "          echo first", "         echo first"},
		{"duplicate-step", "      - name: Other", "      - name: Exact"},
		{"duplicate-run", "          echo first", "          echo first\n        run: |\n          echo duplicate"},
	} {
		t.Run(change.name, func(t *testing.T) {
			mutated := strings.Replace(valid, change.from, change.to, 1)
			if mutated == valid {
				t.Fatal("fixture failed to mutate")
			}
			if _, err := exactReleaseShell(mutated, "Exact"); err == nil {
				t.Fatal("accepted nonexact or ambiguous run block")
			}
		})
	}
}

const custodyRepo = "GoCodeAlone/workflow-plugin-compute"
const custodyTag = "v0.1.18"
const custodySHA = "0123456789abcdef0123456789abcdef01234567"

type releaseAssetCustody struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Digest string `json:"digest"`
}

// The actual release steps are extracted with the computeReleaseShell
// helper. No separately maintained shell implementation is exercised.
func releaseCustodySteps(t *testing.T) (string, string) {
	t.Helper()
	data, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	goreleaser, err := os.ReadFile("../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := exactYAMLSection(string(goreleaser), "release:", 0)
	if err != nil {
		t.Fatal(err)
	}
	draftKeys := 0
	for _, line := range strings.Split(cfg, "\n") {
		if strings.HasPrefix(line, "  draft:") {
			draftKeys++
			if line != "  draft: true" {
				t.Fatal("GoReleaser must leave assets in draft before qualification")
			}
		}
	}
	if draftKeys != 1 {
		t.Fatal("missing or ambiguous GoReleaser draft setting")
	}
	for _, marker := range []string{
		"release_id: ${{ steps.publish-custody.outputs.release_id }}",
		"RELEASE_ID: ${{ needs.release.outputs.release_id }}",
		"needs: release",
		"group: compute-adapter-release-${{ github.ref }}",
		"cancel-in-progress: false",
	} {
		if strings.Count(workflow, marker) != 1 {
			t.Fatal("missing or ambiguous immutable publication dependency", marker)
		}
	}
	qualification, err := os.ReadFile("../.github/workflows/tag-qualification.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"      - name: Require immutable release policy (read only)",
		"GH_TOKEN: ${{ secrets.RELEASES_TOKEN || github.token }}",
		"gh api --method GET -H 'X-GitHub-Api-Version: 2026-03-10'",
	} {
		if strings.Count(string(qualification), marker) != 1 {
			t.Fatal("missing exact prospective read-only policy qualification", marker)
		}
	}
	last := -1
	for _, marker := range []string{
		"      - name: Require immutable release policy (read only)",
		"      - name: Stage draft with verified GoReleaser",
		"      - name: Verify exact packaged archive custody",
		"      - name: Capture exact generated release asset custody",
		"      - name: Publish GitHub release",
	} {
		if strings.Count(workflow, marker) != 1 || strings.Index(workflow, marker) <= last {
			t.Fatal("missing, repeated or reordered custody phase", marker)
		}
		last = strings.Index(workflow, marker)
	}
	_, capStep, _ := strings.Cut(workflow, "      - name: Capture exact generated release asset custody\n")
	capStep, _, _ = strings.Cut(capStep, "\n      - ")
	_, publishStep, _ := strings.Cut(workflow, "      - name: Publish GitHub release\n")
	if !strings.Contains(capStep, "        id: asset-custody\n") ||
		strings.Contains(capStep, "        if:") || strings.Contains(capStep, "        continue-on-error:") ||
		!strings.Contains(publishStep, "        id: publish-custody\n") ||
		!strings.Contains(publishStep, "        if: ${{ success() }}\n") ||
		!strings.Contains(publishStep, "          GH_TOKEN: ${{ github.token }}\n") ||
		!strings.Contains(publishStep, "          POLICY_TOKEN: ${{ secrets.RELEASES_TOKEN || github.token }}\n") ||
		!strings.Contains(publishStep, "          EXPECTED_ASSET_CUSTODY: ${{ steps.asset-custody.outputs.assets }}\n") ||
		strings.Contains(publishStep, "        continue-on-error:") {
		t.Fatal("missing mandatory same-job custody and publish authority")
	}
	return computeReleaseShell(t, "Capture exact generated release asset custody"), computeReleaseShell(t, "Publish GitHub release")
}

func custodyFixture(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("release custody shell fixtures qualify the Linux hosted release runner")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dist"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	// Expose only the exact tools used by the extracted workflow shell.
	// Never resolve or link gh: the only permitted gh is each fixture's
	// explicitly created synthetic stub. Missing/nonexecuting stubs cannot
	// fall back to an authenticated machine's ambient PATH.
	for _, name := range []string{"bash", "jq", "sha256sum", "wc", "grep", "tar", "gzip", "sort", "realpath"} {
		found, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("required fixture tool %s: %v", name, err)
		}
		absolute, err := filepath.Abs(found)
		if err != nil {
			t.Fatal(err)
		}
		real, err := filepath.EvalSymlinks(absolute)
		if err != nil || !filepath.IsAbs(real) {
			t.Fatalf("cannot resolve fixture tool %s: %v", name, err)
		}
		info, err := os.Lstat(real)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			t.Fatalf("nonregular or nonexecutable fixture tool %s", name)
		}
		if err := os.Symlink(real, filepath.Join(dir, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeCustodyFixture(t *testing.T, dir string) []releaseAssetCustody {
	t.Helper()
	var assets []releaseAssetCustody
	var checks strings.Builder
	for _, osName := range []string{"darwin", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			if (osName == "darwin" && arch != "arm64") || (osName == "linux" && arch != "amd64") {
				continue
			}
			name := "workflow-plugin-compute-" + osName + "-" + arch + ".tar.gz"
			data := []byte("synthetic archive for " + name + "\n")
			if err := os.WriteFile(filepath.Join(dir, "dist", name), data, 0600); err != nil {
				t.Fatal(err)
			}
			hash := fmt.Sprintf("%x", sha256.Sum256(data))
			fmt.Fprintf(&checks, "%s  %s\n", hash, name)
			assets = append(assets, releaseAssetCustody{name, len(data), "sha256:" + hash})
		}
	}
	data := []byte(checks.String())
	if err := os.WriteFile(filepath.Join(dir, "dist", "checksums.txt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return append([]releaseAssetCustody{{"checksums.txt", len(data), fmt.Sprintf("sha256:%x", sha256.Sum256(data))}}, assets...)
}

func runCustodyShell(t *testing.T, dir, script string, env ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "bin", "bash"), "-c", script)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + filepath.Join(dir, "bin"), "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "GITHUB_REPOSITORY=" + custodyRepo, "GITHUB_REF_NAME=" + custodyTag, "GITHUB_SHA=" + custodySHA, "GITHUB_OUTPUT=" + filepath.Join(dir, "output"), "GH_TOKEN=synthetic-publish", "POLICY_TOKEN=synthetic-policy"}, env...)
	return cmd.CombinedOutput()
}
func TestReleaseAssetCustodyGatesGeneratedBytes(t *testing.T) {
	capture, _ := releaseCustodySteps(t)
	for _, kind := range []string{"exact", "missing", "empty", "symlink", "wrong-checksum", "extra-checksum", "extra-no-final-newline", "duplicate-checksum", "path-checksum"} {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			want := writeCustodyFixture(t, dir)
			archive := filepath.Join(dir, "dist", want[1].Name)
			var err error
			switch kind {
			case "missing":
				err = os.Remove(archive)
			case "empty":
				err = os.WriteFile(archive, nil, 0600)
			case "symlink":
				err = os.Remove(archive)
				if err == nil {
					err = os.Symlink(filepath.Join(dir, "dist", want[2].Name), archive)
				}
			case "wrong-checksum":
				err = os.WriteFile(archive, []byte("changed"), 0600)
			case "extra-checksum", "extra-no-final-newline", "duplicate-checksum", "path-checksum":
				f, e := os.OpenFile(filepath.Join(dir, "dist", "checksums.txt"), os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				extra := "unexpected extra checksum\n"
				switch kind {
				case "extra-no-final-newline":
					extra = "unexpected extra checksum"
				case "duplicate-checksum":
					extra = strings.TrimPrefix(want[1].Digest, "sha256:") + "  " + want[1].Name + "\n"
				case "path-checksum":
					extra = strings.TrimPrefix(want[1].Digest, "sha256:") + "  ../unexpected-path"
				}
				_, err = f.WriteString(extra)
				_ = f.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := runCustodyShell(t, dir, capture)
			path := filepath.Join(dir, "output")
			if kind != "exact" {
				if err == nil {
					t.Fatalf("accepted %s: %s", kind, out)
				}
				if b, e := os.ReadFile(path); e == nil && len(b) != 0 {
					t.Fatal("refused input emitted receipt")
				}
				return
			}
			if err != nil {
				t.Fatalf("capture: %v %s", err, out)
			}
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			var got []releaseAssetCustody
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(string(raw), "assets="))), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %v want %v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("receipt mismatch %v / %v", got[i], want[i])
				}
			}
		})
	}
}

func TestReleaseAssetCustodyRejectsUnqualifiedPublicRelease(t *testing.T) {
	_, publish := releaseCustodySteps(t)
	var cases []string
	cases = append(cases, "exact", "annotated", "branch-collision", "branch-only", "foreign-ref", "annotated-wrong-object", "annotated-cycle", "drift-before-patch", "patch-failure", "policy-disabled", "policy-denied", "policy-drift-before-patch")
	for _, k := range []string{"wrong-tag", "wrong-commit", "unsigned-commit", "missing-asset", "extra-asset", "duplicate-asset", "wrong-digest", "wrong-size", "not-uploaded", "missing-digest", "prerelease", "missing-prerelease", "invalid-json", "multiple-json", "api-failure", "wrong-id"} {
		cases = append(cases, "pre-"+k, "post-"+k)
	}
	for _, k := range []string{"wrong-id", "wrong-tag", "wrong-digest", "wrong-size", "missing-asset", "non-draft", "api-failure", "invalid-json"} {
		cases = append(cases, "final-draft-"+k)
	}
	cases = append(cases, "pre-non-draft", "pre-missing-release", "pre-duplicate-tag", "pre-no-receipt", "pre-malformed-receipt", "pre-missing-receipt-asset", "post-draft", "post-mutable", "post-missing-immutable", "post-missing-published-at")
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			want := writeCustodyFixture(t, dir)
			receipt, _ := json.Marshal(want)
			makeRelease := func(draft bool) map[string]any {
				assets := []map[string]any{}
				for _, a := range want {
					assets = append(assets, map[string]any{"name": a.Name, "size": a.Size, "digest": a.Digest, "state": "uploaded"})
				}
				r := map[string]any{"id": 12345, "tag_name": custodyTag, "draft": draft, "immutable": !draft, "prerelease": false, "assets": assets}
				if !draft {
					r["published_at"] = "2026-01-01T00:00:00Z"
				}
				return r
			}
			makeCommit := func() map[string]any {
				return map[string]any{"sha": custodySHA, "commit": map[string]any{"verification": map[string]any{"verified": true}}}
			}
			draft, published := makeRelease(true), makeRelease(false)
			preCommit, postCommit := makeCommit(), makeCommit()
			mutate := func(mode string, r, c map[string]any) {
				assets := r["assets"].([]map[string]any)
				switch mode {
				case "wrong-tag":
					r["tag_name"] = "v0.1.19"
				case "wrong-commit":
					c["sha"] = strings.Repeat("a", 40)
				case "unsigned-commit":
					c["commit"] = map[string]any{"verification": map[string]any{"verified": false}}
				case "missing-asset":
					r["assets"] = assets[:2]
				case "extra-asset":
					r["assets"] = append(assets, map[string]any{"name": "extra", "size": 1, "digest": "sha256:" + strings.Repeat("a", 64), "state": "uploaded"})
				case "duplicate-asset":
					assets[1] = assets[0]
				case "wrong-digest":
					assets[1]["digest"] = "sha256:" + strings.Repeat("b", 64)
				case "wrong-size":
					assets[1]["size"] = 1000
				case "not-uploaded":
					assets[1]["state"] = "new"
				case "missing-digest":
					delete(assets[1], "digest")
				case "prerelease":
					r["prerelease"] = true
				case "missing-prerelease":
					delete(r, "prerelease")
				case "wrong-id":
					if strings.HasPrefix(kind, "pre-") {
						r["id"] = 0
					} else {
						r["id"] = 67890
					}
				case "non-draft":
					r["draft"] = false
				case "draft":
					r["draft"] = true
				case "mutable":
					r["immutable"] = false
				case "missing-immutable":
					delete(r, "immutable")
				case "missing-published-at":
					delete(r, "published_at")
				}
			}
			if strings.HasPrefix(kind, "pre-") {
				mutate(strings.TrimPrefix(kind, "pre-"), draft, preCommit)
			}
			if strings.HasPrefix(kind, "post-") {
				mutate(strings.TrimPrefix(kind, "post-"), published, postCommit)
			}
			// Real --paginate --slurp response is a single JSON array of page arrays.
			listing := [][]map[string]any{{draft, {"id": 99, "tag_name": "v0.1.17", "draft": false}}}
			if kind == "pre-missing-release" {
				listing = [][]map[string]any{{{"id": 99, "tag_name": "v0.1.17"}}}
			}
			if kind == "pre-duplicate-tag" {
				listing = append(listing, []map[string]any{draft})
			}
			switch kind {
			case "pre-no-receipt":
				receipt = nil
			case "pre-malformed-receipt":
				receipt = []byte("not-json")
			case "pre-missing-receipt-asset":
				receipt, _ = json.Marshal(want[:2])
			}
			dr, _ := json.Marshal(listing)
			finalDraft := makeRelease(true)
			if strings.HasPrefix(kind, "final-draft-") {
				mutate(strings.TrimPrefix(kind, "final-draft-"), finalDraft, makeCommit())
			}
			current, _ := json.Marshal(finalDraft)
			if kind == "final-draft-invalid-json" {
				current = []byte("not-json")
			}
			rel, _ := json.Marshal(published)
			pre, _ := json.Marshal(preCommit)
			post, _ := json.Marshal(postCommit)
			if kind == "pre-invalid-json" {
				dr = []byte("not-json")
			}
			if kind == "post-invalid-json" {
				rel = []byte("not-json")
			}
			if kind == "pre-multiple-json" {
				dr = append(append([]byte{}, dr...), append([]byte("\n"), dr...)...)
			}
			if kind == "post-multiple-json" {
				rel = append(append([]byte{}, rel...), append([]byte("\n"), rel...)...)
			}
			calls := filepath.Join(dir, "calls")
			stub := `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == api && "$2" == --method && ! -v POLICY_TOKEN ]]
if [[ "${@: -1}" == repos/GoCodeAlone/workflow-plugin-compute/immutable-releases ]]; then
  [[ "$GH_TOKEN" == synthetic-policy && "$3" == GET ]]
else
  [[ "$GH_TOKEN" == synthetic-publish ]]
fi
case "$3:${@: -1}" in
  GET:repos/GoCodeAlone/workflow-plugin-compute/immutable-releases)
    echo policy >> "$CALLS"
    [[ "$MODE" != policy-denied ]] || exit 9
    if [[ "$MODE" == policy-disabled ]] || { [[ "$MODE" == policy-drift-before-patch ]] && grep -Fxq draft "$CALLS"; }; then
      printf '%s\n' '{"enabled":false}'
    else
      printf '%s\n' '{"enabled":true}'
    fi ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/git/ref/tags/v0.1.18)
    echo ref >> "$CALLS"
    if [[ "$MODE" == branch-only ]]; then
      exit 9
    elif [[ "$MODE" == foreign-ref ]]; then
      printf '%s\n' '{"ref":"refs/heads/v0.1.18","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}'
    elif [[ "$MODE" == drift-before-patch ]] && grep -Fxq draft "$CALLS"; then
      printf '%s\n' '{"ref":"refs/tags/v0.1.18","object":{"type":"commit","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
    elif [[ "$MODE" == annotated* ]]; then
      printf '%s\n' '{"ref":"refs/tags/v0.1.18","object":{"type":"tag","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}'
    else
      printf '%s\n' '{"ref":"refs/tags/v0.1.18","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}'
    fi ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/git/tags/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)
    echo peel >> "$CALLS"
    case "$MODE" in
      annotated-cycle) printf '%s\n' '{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","object":{"type":"tag","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}' ;;
      annotated-wrong-object) printf '%s\n' '{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}' ;;
      *) printf '%s\n' '{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","object":{"type":"commit","sha":"0123456789abcdef0123456789abcdef01234567"}}' ;;
    esac ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/commits/v0.1.18)
    # A same-named branch exists but must never be used as release authority.
    [[ "$MODE" == branch-collision ]] || exit 97
    printf '%s\n' '{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","commit":{"verification":{"verified":true}}}' ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/commits/0123456789abcdef0123456789abcdef01234567)
    echo commit >> "$CALLS"
    if grep -Fxq patch "$CALLS"; then printf '%s\n' "$POST_COMMIT_JSON"; else printf '%s\n' "$PRE_COMMIT_JSON"; fi ;;
  'GET:repos/GoCodeAlone/workflow-plugin-compute/releases?per_page=100')
    echo draft >> "$CALLS"; [[ "$MODE" != pre-api-failure ]] || exit 9
    printf '%s\n' "$DRAFT_JSON" ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/releases/12345)
    [[ "$*" == 'api --method GET repos/GoCodeAlone/workflow-plugin-compute/releases/12345' ]]
    echo final-draft >> "$CALLS"; [[ "$MODE" != final-draft-api-failure ]] || exit 9
    printf '%s\n' "$CURRENT_DRAFT_JSON" ;;
  PATCH:repos/GoCodeAlone/workflow-plugin-compute/releases/12345)
    [[ "$*" == 'api --method PATCH -F draft=false repos/GoCodeAlone/workflow-plugin-compute/releases/12345' ]]
    echo patch >> "$CALLS"; [[ "$MODE" != patch-failure ]] || exit 9 ;;
  GET:repos/GoCodeAlone/workflow-plugin-compute/releases/tags/v0.1.18)
    echo published >> "$CALLS"; [[ "$MODE" != post-api-failure ]] || exit 9
    printf '%s\n' "$RELEASE_JSON" ;;
  *) exit 97 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "bin", "gh"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			out, err := runCustodyShell(t, dir, publish, "EXPECTED_ASSET_CUSTODY="+string(receipt), "DRAFT_JSON="+string(dr), "CURRENT_DRAFT_JSON="+string(current), "RELEASE_JSON="+string(rel), "PRE_COMMIT_JSON="+string(pre), "POST_COMMIT_JSON="+string(post), "CALLS="+calls, "MODE="+kind)
			if (kind == "exact" || kind == "annotated" || kind == "branch-collision") != (err == nil) {
				t.Fatalf("kind %s: %v %s", kind, err, out)
			}
			b, _ := os.ReadFile(calls)
			got := strings.Count(string(b), "patch\n")
			wantPatch := 0
			if kind == "exact" || kind == "annotated" || kind == "branch-collision" || kind == "patch-failure" || strings.HasPrefix(kind, "post-") {
				wantPatch = 1
			}
			if got != wantPatch {
				t.Fatalf("unexpected publish calls for %s: got %d want %d, log %q", kind, got, wantPatch, b)
			}
			if (kind == "exact" || kind == "branch-collision") && string(b) != "policy\nref\ncommit\ndraft\npolicy\nref\ncommit\nfinal-draft\npatch\nref\ncommit\npublished\n" {
				t.Fatalf("wrong release custody sequence %q", b)
			}
			if kind == "annotated" && string(b) != "policy\nref\npeel\ncommit\ndraft\npolicy\nref\npeel\ncommit\nfinal-draft\npatch\nref\npeel\ncommit\npublished\n" {
				t.Fatalf("wrong annotated release custody sequence %q", b)
			}
			if strings.HasPrefix(kind, "final-draft-") && string(b) != "policy\nref\ncommit\ndraft\npolicy\nref\ncommit\nfinal-draft\n" {
				t.Fatalf("last draft drift must refuse exactly before PATCH: %q", b)
			}
			if kind == "annotated-cycle" && strings.Count(string(b), "peel\n") != 4 {
				t.Fatalf("annotation peel not bounded: %q", b)
			}
		})
	}
}

func TestReleaseCoordinatorPreTagRequiresActualImmutablePolicy(t *testing.T) {
	script, err := filepath.Abs("../scripts/check-release-immutability.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"exact", "empty-page", "no-pages", "disabled", "missing-setting", "malformed-setting", "multiple-setting", "denied", "wrong-main", "unsigned-main", "existing-tag", "existing-release", "bad-sha", "bad-tag"} {
		t.Run(kind, func(t *testing.T) {
			dir := custodyFixture(t)
			settings := `{"enabled":true,"enforced_by_owner":false}`
			main := fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":true}}}`, custodySHA)
			refs := `[]`
			releases := `[[{"tag_name":"v0.1.17","draft":false}]]`
			sha, tag := custodySHA, custodyTag
			switch kind {
			case "disabled":
				settings = `{"enabled":false}`
			case "missing-setting":
				settings = `{}`
			case "malformed-setting":
				settings = `{"enabled":"true"}`
			case "multiple-setting":
				settings = `{"enabled":false} {"enabled":true}`
			case "wrong-main":
				main = fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":true}}}`, strings.Repeat("a", 40))
			case "unsigned-main":
				main = fmt.Sprintf(`{"sha":%q,"commit":{"verification":{"verified":false}}}`, custodySHA)
			case "existing-tag":
				refs = `[{"ref":"refs/tags/v0.1.18"}]`
			case "existing-release":
				releases = `[[{"tag_name":"v0.1.18","draft":true}]]`
			case "no-pages":
				releases = `[]`
			case "empty-page":
				releases = `[[]]`
			case "bad-sha":
				sha = "main"
			case "bad-tag":
				tag = "latest"
			}
			stub := `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == api && "$2" == --method && "$3" == GET ]]
case "${@: -1}" in
  repos/GoCodeAlone/workflow-plugin-compute/immutable-releases) [[ "$MODE" != denied ]] || exit 9; printf '%s\n' "$SETTINGS_JSON" ;;
  repos/GoCodeAlone/workflow-plugin-compute/commits/main) printf '%s\n' "$MAIN_JSON" ;;
  repos/GoCodeAlone/workflow-plugin-compute/git/matching-refs/tags/v0.1.18) printf '%s\n' "$REFS_JSON" ;;
  'repos/GoCodeAlone/workflow-plugin-compute/releases?per_page=100') printf '%s\n' "$RELEASES_JSON" ;;
  *) exit 97 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "bin", "gh"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, filepath.Join(dir, "bin", "bash"), script, sha, tag)
			cmd.WaitDelay = 2 * time.Second
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin"), "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "MODE=" + kind, "SETTINGS_JSON=" + settings, "MAIN_JSON=" + main, "REFS_JSON=" + refs, "RELEASES_JSON=" + releases}
			out, err := cmd.CombinedOutput()
			if (kind == "exact" || kind == "empty-page") != (err == nil) {
				t.Fatalf("%s: %v %s", kind, err, out)
			}
		})
	}
}

func TestReleaseAssetCustodyNoAmbientGH(t *testing.T) {
	_, publish := releaseCustodySteps(t)
	script, err := filepath.Abs("../scripts/check-release-immutability.sh")
	if err != nil {
		t.Fatal(err)
	}
	ambient := t.TempDir()
	receipt := filepath.Join(ambient, "gh.called")
	// This sentinel is deliberately not in the fixture's tool allowlist.
	// It records any regression to an ambient PATH, without making an API call.
	if err := os.WriteFile(filepath.Join(ambient, "gh"), []byte("#!/bin/sh\nprintf called > \"$0.called\"\nexit 99\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", ambient+":"+os.Getenv("PATH"))
	for _, phase := range []string{"publish", "pretag"} {
		for _, mode := range []string{"missing", "nonexecutable"} {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				dir := custodyFixture(t)
				if mode == "nonexecutable" {
					if err := os.WriteFile(filepath.Join(dir, "bin", "gh"), []byte("#!/bin/sh\nexit 99\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				var runErr error
				if phase == "publish" {
					want := writeCustodyFixture(t, dir)
					data, err := json.Marshal(want)
					if err != nil {
						t.Fatal(err)
					}
					_, runErr = runCustodyShell(t, dir, publish, "EXPECTED_ASSET_CUSTODY="+string(data))
				} else {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, filepath.Join(dir, "bin", "bash"), script, custodySHA, custodyTag)
					cmd.WaitDelay = 2 * time.Second
					cmd.Dir = dir
					cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin"), "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C"}
					_, runErr = cmd.CombinedOutput()
				}
				if runErr == nil {
					t.Fatal("publication/pretag accepted absent fixture gh")
				}
				if _, err := os.Stat(receipt); !os.IsNotExist(err) {
					t.Fatalf("ambient gh reached: %v", err)
				}
			})
		}
	}
}

func TestReleasePackagedArchiveCustody(t *testing.T) {
	step := computeReleaseShell(t, "Verify exact packaged archive custody")
	for _, mode := range []string{"exact", "missing-platform", "duplicate-platform", "wrong-wire-type", "path-alias", "wrong-manifest", "wrong-binary", "extra-member", "duplicate-member", "symlink-member", "wrong-stamp", "symlink-archive", "wrong-release-metadata"} {
		t.Run(mode, func(t *testing.T) {
			dir := custodyFixture(t)
			manifest := []byte(`{"name":"workflow-plugin-compute","version":"0.1.18"}`)
			if mode == "wrong-stamp" {
				manifest = []byte(`{"name":"workflow-plugin-compute","version":"0.1.17"}`)
			}
			if err := os.WriteFile(filepath.Join(dir, "plugin.json"), manifest, 0600); err != nil {
				t.Fatal(err)
			}
			metadata := map[string]any{"project_name": "workflow-plugin-compute", "version": "0.1.18", "tag": custodyTag, "commit": custodySHA, "runtime": map[string]string{"goos": "linux", "goarch": "amd64"}}
			if mode == "wrong-release-metadata" {
				metadata["commit"] = strings.Repeat("b", 40)
			}
			meta, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "dist", "metadata.json"), meta, 0600); err != nil {
				t.Fatal(err)
			}
			var inventory []map[string]any
			for _, osName := range []string{"darwin", "linux"} {
				for _, arch := range []string{"amd64", "arm64"} {
					if (osName == "darwin" && arch != "arm64") || (osName == "linux" && arch != "amd64") {
						continue
					}
					first := osName == "darwin" && arch == "arm64"
					binary := []byte("synthetic binary " + osName + "/" + arch)
					rel := "dist/" + osName + "-" + arch + "/workflow-plugin-compute"
					abs := filepath.Join(dir, rel)
					if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(abs, binary, 0700); err != nil {
						t.Fatal(err)
					}
					wireType := 4
					path := rel
					if first && mode == "wrong-wire-type" {
						wireType = 1
					}
					if first && mode == "path-alias" {
						path = "dist/../" + rel
					}
					record := map[string]any{"type": "Binary", "name": "workflow-plugin-compute", "goos": osName, "goarch": arch, "path": path, "internal_type": wireType}
					if !(first && mode == "missing-platform") {
						inventory = append(inventory, record)
					}
					if first && mode == "duplicate-platform" {
						inventory = append(inventory, record)
					}
					archive := filepath.Join(dir, "dist", "workflow-plugin-compute-"+osName+"-"+arch+".tar.gz")
					f, err := os.Create(archive)
					if err != nil {
						t.Fatal(err)
					}
					gz := gzip.NewWriter(f)
					tw := tar.NewWriter(gz)
					write := func(name string, data []byte, typ byte) {
						t.Helper()
						h := &tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: typ}
						if typ == tar.TypeSymlink {
							h.Size = 0
							h.Linkname = "workflow-plugin-compute"
						}
						if err := tw.WriteHeader(h); err != nil {
							t.Fatal(err)
						}
						if typ == tar.TypeReg {
							if _, err := tw.Write(data); err != nil {
								t.Fatal(err)
							}
						}
					}
					archivedBinary, archivedManifest := binary, manifest
					if first && mode == "wrong-binary" {
						archivedBinary = []byte("other binary")
					}
					if first && mode == "wrong-manifest" {
						archivedManifest = []byte(`{"name":"workflow-plugin-compute","version":"other"}`)
					}
					write("workflow-plugin-compute", archivedBinary, tar.TypeReg)
					if first && mode == "symlink-member" {
						write("plugin.json", nil, tar.TypeSymlink)
					} else {
						write("plugin.json", archivedManifest, tar.TypeReg)
					}
					if first && mode == "extra-member" {
						write("extra", []byte("extra"), tar.TypeReg)
					}
					if first && mode == "duplicate-member" {
						write("workflow-plugin-compute", archivedBinary, tar.TypeReg)
					}
					if err := tw.Close(); err != nil {
						t.Fatal(err)
					}
					if err := gz.Close(); err != nil {
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
					if first && mode == "symlink-archive" {
						if err := os.Rename(archive, archive+".real"); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(archive+".real", archive); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			data, err := json.Marshal(inventory)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "dist", "artifacts.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			out, err := runCustodyShell(t, dir, step)
			if (mode == "exact") != (err == nil) {
				t.Fatalf("archive custody %s: %v %s", mode, err, out)
			}
		})
	}
}
