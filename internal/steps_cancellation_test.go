package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
	coreprotocol "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// The pinned adapter decodes task snapshots through workflow-compute. Use
// Core's actual wire status even if the adapter doesn't re-export the name.
const canceledTaskStatus = protocol.TaskStatus(coreprotocol.TaskCanceled)

type cancellationCase struct {
	name       string
	terminal   protocol.TaskStatus
	active     bool // one queued snapshot before the terminal snapshot
	delayProof bool // success control: first proof list lacks the source
}

// Serial only: the adapter constructs http.Client with the default transport.
// Exercise the advertised SDK steps without a listener, server or worker.
func TestRegisteredComputeTaskCancellation(t *testing.T) {
	for _, kind := range []string{"wait", "map", "chain"} {
		for _, require := range []bool{true, false} {
			for _, tc := range []cancellationCase{
				{name: "canceled_stale_accepted", terminal: canceledTaskStatus},
				{name: "active_then_canceled", active: true, terminal: canceledTaskStatus},
				{name: "failed", terminal: protocol.TaskFailed},
				{name: "succeeded", terminal: protocol.TaskSucceeded},
				{name: "active_then_succeeded", active: true, terminal: protocol.TaskSucceeded},
				{name: "proof_arrives_later", terminal: protocol.TaskSucceeded, delayProof: true},
			} {
				t.Run(fmt.Sprintf("%s/require_proof_%t/%s", kind, require, tc.name), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						tc.run(t, kind, require)
					})
				})
			}
		}
	}
}

func (tc cancellationCase) run(t *testing.T, kind string, require bool) {
	t.Helper()
	cfg := map[string]any{
		"server_url": "https://compute.invalid", "auth_token_ref": "secret:compute-token",
		"poll_interval": "1s", "timeout": "8s", "require_proof": require,
	}
	var wantCalls []string
	switch kind {
	case "wait":
		cfg["task_id"] = "source"
	case "map":
		// Independent members are submitted up front. A canceled member
		// must stop the map even if a preceding member is still active.
		cfg["tasks"] = []any{taskConfigMap("peer"), taskConfigMap("source")}
		wantCalls = []string{"post peer", "post source"}
	case "chain":
		first, next := taskConfigMap("upstream"), taskConfigMap("downstream")
		first["task_id"], next["task_id"] = "source", "child"
		next["depends_on"] = []string{"upstream"}
		cfg["steps"] = []any{first, next}
		wantCalls = []string{"post source"}
	}
	plugin := NewPlugin().(*computePlugin)
	stepType := "step.compute_" + kind
	if !slices.Contains(plugin.StepTypes(), stepType) {
		t.Fatal("missing registered step")
	}
	step, err := plugin.CreateStep(stepType, "fixture", cfg)
	if err != nil {
		t.Fatalf("registered constructor: %v", err)
	}

	success := tc.terminal == protocol.TaskSucceeded
	if tc.active {
		wantCalls = append(wantCalls, "tasks")
	}
	wantCalls = append(wantCalls, "tasks")
	if success {
		wantCalls = append(wantCalls, "proofs")
		if tc.delayProof && require {
			wantCalls = append(wantCalls, "tasks", "proofs")
		}
		if kind == "chain" {
			wantCalls = append(wantCalls, "post child", "tasks", "proofs")
		}
	}

	terminalPoll := 1
	if tc.active {
		terminalPoll = 2
	}
	peerStatus := protocol.TaskSucceeded
	if tc.active && !success {
		peerStatus = protocol.TaskQueued
	}
	var calls []string
	var snapshots, proofLists int
	var childSubmitted bool
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	http.DefaultTransport = standaloneContainerTransport(func(req *http.Request) (*http.Response, error) {
		if req.Body != nil {
			defer req.Body.Close()
		}
		if len(calls) >= 8 || req.URL.Scheme != "https" || req.URL.Host != "compute.invalid" || req.URL.RawQuery != "" {
			t.Error("unexpected request or exceeded fixture request budget")
			return nil, errors.New("request refused")
		}
		code := http.StatusOK
		var payload any
		switch req.Method + " " + req.URL.Path {
		case "POST /v1/tasks":
			var task protocol.Task
			if req.Body == nil || json.NewDecoder(io.LimitReader(req.Body, 64<<10)).Decode(&task) != nil || task.Status != protocol.TaskQueued {
				t.Error("invalid submitted task")
				return nil, errors.New("invalid fixture request")
			}
			calls = append(calls, "post "+task.ID)
			childSubmitted = childSubmitted || task.ID == "child"
			code, payload = http.StatusCreated, map[string]any{"task": task}
		case "GET /v1/tasks":
			calls = append(calls, "tasks")
			snapshots++
			// Turn a terminal re-poll into a bounded, observable fault.
			if !success && snapshots > terminalPoll {
				return nil, errors.New("unexpected poll after terminal snapshot")
			}
			status := tc.terminal
			if tc.active && snapshots == 1 {
				status = protocol.TaskQueued
			}
			tasks := []protocol.Task{{ID: "source", OrgID: "org-1", PoolID: "pool-1", Status: status}}
			if kind == "map" {
				tasks = append(tasks, protocol.Task{ID: "peer", OrgID: "org-1", PoolID: "pool-1", Status: peerStatus})
			}
			if childSubmitted {
				tasks = append(tasks, protocol.Task{ID: "child", OrgID: "org-1", PoolID: "pool-1", Status: protocol.TaskSucceeded})
			}
			payload = taskList{Tasks: tasks}
		case "GET /v1/proofs":
			calls = append(calls, "proofs")
			proofLists++
			// Serve the same accepted receipt even for a canceled task. A
			// terminal-only fix would wrongly allow this proof to win.
			proofs := make([]protocol.ProofReceipt, 0, 2)
			for _, id := range []string{"source", "peer", "child"} {
				if (id == "source" && tc.delayProof && proofLists == 1) ||
					(id == "peer" && kind != "map") || (id == "child" && !childSubmitted) {
					continue
				}
				proof := proofReceipt(id)
				proof.ID = "accepted-" + id
				proof.ResultPreview = map[string]any{"marker": id}
				proofs = append(proofs, proof)
			}
			payload = map[string]any{"proofs": proofs}
		default:
			t.Error("unexpected adapter effect")
			return nil, errors.New("unexpected route")
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Request: req,
			Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := time.Now()
	result, err := step.Execute(ctx, nil, nil, nil, nil, runtimeSecrets())
	if !slices.Equal(calls, wantCalls) {
		t.Errorf("adapter calls %v, want %v", calls, wantCalls)
	}
	if err != nil || result == nil || ctx.Err() != nil {
		t.Fatal("expected a completed SDK result within the request budget")
	}
	if !success && time.Since(started) != time.Duration(terminalPoll-1)*time.Second {
		t.Error("terminal failure did not stop at its first observable snapshot")
	}
	if result.StopPipeline != !success || !reflect.DeepEqual(result.Output, tc.wantOutput(kind, require, peerStatus)) {
		t.Errorf("expected status %s, stop=%t and exact task, error and proof fields", tc.terminal, !success)
	}
}

// Compare the whole output, including the absence of stale proof, worker,
// artifact, preview or success credit on a terminal failure.
func (tc cancellationCase) wantOutput(kind string, require bool, peerStatus protocol.TaskStatus) map[string]any {
	success := tc.terminal == protocol.TaskSucceeded
	row := func(id string, status protocol.TaskStatus, proven bool) map[string]any {
		out := map[string]any{"task_id": id, "status": string(status), "org_id": "org-1", "pool_id": "pool-1"}
		if proven {
			out["proof_id"], out["proof_status"], out["proof_provider"] = "accepted-"+id, "accepted", "signed-receipt"
			out["worker_id"], out["artifact_hash"] = "worker-1", "artifact-sha256"
			out["result_preview"] = map[string]any{"marker": id}
		}
		return out
	}
	source := row("source", tc.terminal, success && (!tc.delayProof || require))
	msg := fmt.Sprintf("task %q %s", "source", tc.terminal)
	if !success {
		source["error"] = msg
	}
	want := source
	switch kind {
	case "map":
		want = map[string]any{"tasks": []map[string]any{row("peer", peerStatus, success), source}}
		if !success {
			want["error"] = msg
		}
	case "chain":
		source["step_id"] = "upstream"
		rows := []map[string]any{source}
		want = map[string]any{}
		if success {
			child := row("child", protocol.TaskSucceeded, true)
			child["step_id"] = "downstream"
			rows = append(rows, child)
		} else {
			want["error"], want["step_id"] = `step "upstream": `+msg, "upstream"
		}
		want["steps"] = rows
	}
	return want
}
