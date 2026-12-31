package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestPublicCoreEnrollmentUsesExactWire(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/agents/enroll" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("wrong enrollment request")
		}
		var in protocol.AgentEnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ProtocolVersion != protocol.Version ||
			in.ID != "worker-1" || in.OrgID != "org-1" || in.PoolID != "pool-1" {
			t.Error("wrong enrollment wire")
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(protocol.AgentEnrollResponse{Agent: protocol.Agent{
			ID: in.ID, OrgID: in.OrgID, PoolID: in.PoolID, Status: protocol.AgentOnline,
		}})
	}))
	defer server.Close()
	client, err := newComputeClient(server.URL, "fixture-token", 0)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := client.enrollAgent(context.Background(), enrollRequest{ID: "worker-1", OrgID: "org-1", PoolID: "pool-1"})
	if err != nil || agent.ID != "worker-1" {
		t.Fatal("exact enrollment failed")
	}
}

func TestPublicCoreAndLegacyClientDoNotReplayRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var original, redirected atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					redirected.Add(1)
					w.WriteHeader(http.StatusCreated)
					return
				}
				if !strings.HasPrefix(r.URL.Path, "/v1/") || r.Method != http.MethodPost {
					t.Error("unexpected original request")
				}
				original.Add(1)
				http.Redirect(w, r, "/redirected", status)
			}))
			defer server.Close()
			client, err := newComputeClient(server.URL, "fixture-token", 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.enrollAgent(t.Context(), enrollRequest{ID: "worker-1", OrgID: "org-1", PoolID: "pool-1"}); !isHTTPStatusError(err, status) {
				t.Fatal("generic SDK did not return original refusal")
			}
			if _, err := client.registerGitHubRunner(t.Context(), githubRunnerRegistrationRequest{AgentID: "worker-1", Repository: "example/repo"}); !isHTTPStatusError(err, status) {
				t.Fatal("legacy registered route did not return original refusal")
			}
			if original.Load() != 2 || redirected.Load() != 0 {
				t.Fatal("redirect replay or missing original request")
			}
		})
	}
}

func TestPublicCoreCLIEnrollmentLocalValidation(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var in protocol.AgentEnrollRequest
		if r.Method != http.MethodPost || r.URL.Path != "/v1/agents/enroll" ||
			r.Header.Get("Authorization") != "Bearer fixture-token" ||
			json.NewDecoder(r.Body).Decode(&in) != nil ||
			in.ProtocolVersion != protocol.Version || in.ID != "worker-1" || in.OrgID != "org-1" || in.PoolID != "pool-1" ||
			in.Capabilities.MachineID != "machine-1" || in.Capabilities.MemoryBytes != 4096 ||
			!slices.Contains(in.Capabilities.ExecutorProviders, "fixture-provider") ||
			!slices.Contains(in.Capabilities.WorkloadKinds, string(protocol.WorkloadCommand)) {
			t.Error("wrong CLI enrollment wire")
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(protocol.AgentEnrollResponse{Agent: protocol.Agent{
			ID: in.ID, OrgID: in.OrgID, PoolID: in.PoolID, Status: protocol.AgentOnline,
		}})
	}))
	defer server.Close()
	base := []string{"compute", "enroll", "--server", server.URL, "--token", "fixture-token", "--id", "worker-1", "--org", "org-1", "--pool", "pool-1", "--machine-id", "machine-1", "--memory-bytes", "4096"}
	for _, tc := range []struct {
		name  string
		extra []string
	}{
		{"zero-memory", []string{"--memory-bytes", "0"}},
		{"negative-memory", []string{"--memory-bytes", "-1"}},
		{"blank-id", []string{"--id", " "}},
		{"blank-org", []string{"--org", " "}},
		{"blank-pool", []string{"--pool", " "}},
		{"invalid-machine", []string{"--machine-id", " machine"}},
		{"blank-executor", []string{"--executor", " "}},
		{"empty-workload", []string{"--workload-kind", "command,"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errout bytes.Buffer
			args := append(slices.Clone(base), tc.extra...)
			if code := newCLI(&out, &errout).RunCLI(args); code == 0 || requests.Load() != 0 {
				t.Fatal("invalid local enrollment reached API")
			}
			if strings.Contains(out.String()+errout.String(), "fixture-token") {
				t.Fatal("invalid enrollment leaked credential")
			}
		})
	}
	var out, errout bytes.Buffer
	if code := newCLI(&out, &errout).RunCLI(append(slices.Clone(base), "--executor", "fixture-provider")); code != 0 || requests.Load() != 1 {
		t.Fatalf("valid enrollment failed: %s", errout.String())
	}
}
