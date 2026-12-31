package internal

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestRegisteredComputeWaitCanceledWithStaleStalls(t *testing.T) {
	// Serial, like TestRegisteredComputeTaskCancellation.
	previous := http.DefaultTransport
	defer func() { http.DefaultTransport = previous }()
	snapshot, err := json.Marshal(taskList{
		Tasks: []protocol.Task{{ID: "source", OrgID: "org-1", PoolID: "pool-1", Status: canceledTaskStatus}},
		Stalls: []taskStall{
			{TaskID: "source", Reason: "proof_missing"},
			{TaskID: "source", Reason: "queued_sla_exceeded", AgeMS: 120000},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, requireProof := range []bool{true, false} {
		calls := 0
		http.DefaultTransport = standaloneContainerTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls != 1 || req.Method != http.MethodGet || req.URL.String() != "https://compute.invalid/v1/tasks" {
				return nil, errors.New("unexpected request during cancellation")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(snapshot))}, nil
		})
		step, err := NewPlugin().(*computePlugin).CreateStep("step.compute_wait", "wait", map[string]any{
			"server_url": "https://compute.invalid", "auth_token_ref": "secret:compute-token",
			"task_id": "source", "require_proof": requireProof,
		})
		if err != nil {
			t.Fatal(err)
		}
		result, err := step.Execute(t.Context(), nil, nil, nil, nil, runtimeSecrets())
		want := map[string]any{
			"task_id": "source", "org_id": "org-1", "pool_id": "pool-1",
			"status": "canceled", "error": `task "source" canceled`,
		}
		if err != nil || calls != 1 || result == nil || !result.StopPipeline || !reflect.DeepEqual(result.Output, want) {
			t.Errorf("require_proof=%t: expected only the canceled task and error after one poll", requireProof)
		}
	}
}
