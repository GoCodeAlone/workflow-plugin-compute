package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// Generic Compute operations use the public protocol client. The legacy
// GitHub bridge compatibility endpoints predate that SDK and remain isolated
// here until the registered provider owns their replacement.
type computeClient struct {
	core        *protocol.Client
	legacyBase  *url.URL
	legacyToken string
	legacyHTTP  *http.Client
}

type agentList struct {
	Agents []protocol.Agent `json:"agents"`
}

type taskList = protocol.TaskList
type taskStall = protocol.TaskStall
type contributionList = protocol.ContributionList
type rewardList = protocol.RewardList
type networkAuditsQuery = protocol.NetworkAuditQuery
type networkAuditsResponse = protocol.NetworkAuditList
type networkAuditsSummary = protocol.NetworkAuditListSummary
type networkAuditProjectionSummary = protocol.NetworkAuditProjectionSummary
type networkAuditRawCompatDryRunRequest = protocol.NetworkAuditDryRunRequest
type networkAuditRawCompatDryRunResponse = protocol.NetworkAuditDryRunResponse
type networkAuditDryRunFinding = protocol.NetworkAuditDryRunFinding

func isHTTPStatusError(err error, status int) bool {
	var statusErr protocol.StatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode == status
}

type githubRunnerRegistrationRequest struct {
	AgentID    string   `json:"agent_id"`
	Repository string   `json:"repository"`
	Labels     []string `json:"labels,omitempty"`
}

type githubRunnerRegistration struct {
	ID           string    `json:"id"`
	AgentID      string    `json:"agent_id"`
	OrgID        string    `json:"org_id"`
	PoolID       string    `json:"pool_id"`
	Repository   string    `json:"repository"`
	RunnerName   string    `json:"runner_name"`
	Labels       []string  `json:"labels"`
	RegisteredAt time.Time `json:"registered_at"`
}

type githubRunnerJobRequest struct {
	Repository         string            `json:"repository,omitempty"`
	RegistrationID     string            `json:"registration_id"`
	WorkflowRunID      int64             `json:"workflow_run_id"`
	WorkflowRunAttempt int64             `json:"workflow_run_attempt,omitempty"`
	WorkflowJobID      int64             `json:"workflow_job_id"`
	WorkflowJobName    string            `json:"workflow_job_name"`
	Ref                string            `json:"ref,omitempty"`
	SHA                string            `json:"sha,omitempty"`
	PolicyID           string            `json:"policy_id"`
	TimeoutSeconds     int               `json:"timeout_seconds,omitempty"`
	CommandArgs        []string          `json:"command_args"`
	Labels             map[string]string `json:"labels,omitempty"`
}

func newComputeClient(serverURL, token string, timeout time.Duration) (*computeClient, error) {
	core, err := protocol.NewClient(protocol.ClientConfig{ServerURL: serverURL, Token: token, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	parsed, err := url.ParseRequestURI(serverURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &computeClient{
		core:        core,
		legacyBase:  parsed,
		legacyToken: token,
		legacyHTTP:  protocol.CloneHTTPClientWithoutRedirects(&http.Client{Timeout: timeout}),
	}, nil
}

func (c *computeClient) submitTask(ctx context.Context, task protocol.Task) (protocol.Task, error) {
	return c.core.SubmitTask(ctx, task)
}
func (c *computeClient) enrollAgent(ctx context.Context, req enrollRequest) (protocol.Agent, error) {
	return c.core.EnrollAgent(ctx, req)
}
func (c *computeClient) listAgents(ctx context.Context) (agentList, error) {
	agents, err := c.core.ListAgents(ctx)
	return agentList{Agents: agents}, err
}
func (c *computeClient) listTasks(ctx context.Context) (taskList, error) {
	return c.core.ListTasks(ctx)
}
func (c *computeClient) taskSnapshot(ctx context.Context, id string) (protocol.Task, bool, []taskStall, error) {
	return c.core.TaskSnapshot(ctx, id)
}
func (c *computeClient) listProofs(ctx context.Context) ([]protocol.ProofReceipt, error) {
	return c.core.ListProofs(ctx)
}
func (c *computeClient) findProof(ctx context.Context, taskID string) (protocol.ProofReceipt, bool, error) {
	return c.core.FindProof(ctx, taskID)
}
func (c *computeClient) contributions(ctx context.Context, accountID string) (contributionList, error) {
	return c.core.Contributions(ctx, accountID)
}
func (c *computeClient) rewards(ctx context.Context) (rewardList, error) {
	return c.core.ListRewards(ctx)
}
func (c *computeClient) listNetworkAudits(ctx context.Context, query networkAuditsQuery) (networkAuditsResponse, error) {
	query.ClientCompatibility = "workflow-plugin-compute"
	return c.core.ListNetworkAudits(ctx, query)
}
func (c *computeClient) networkAuditRawCompatDryRun(ctx context.Context, req networkAuditRawCompatDryRunRequest) (networkAuditRawCompatDryRunResponse, error) {
	return c.core.NetworkAuditRawCompatDryRun(ctx, req, "workflow-plugin-compute")
}
func (c *computeClient) agentSetupPreview(ctx context.Context, req protocol.AgentSetupInvitePreviewRequest) (protocol.AgentSetupInvitePreviewResponse, error) {
	return c.core.AgentSetupPreview(ctx, req)
}
func (c *computeClient) agentSetupClaim(ctx context.Context, req protocol.AgentSetupInviteClaimRequest) (protocol.AgentSetupInviteClaimResponse, error) {
	return c.core.AgentSetupClaim(ctx, req)
}

func (c *computeClient) registerGitHubRunner(ctx context.Context, req githubRunnerRegistrationRequest) (githubRunnerRegistration, error) {
	var out struct {
		Registration githubRunnerRegistration `json:"registration"`
	}
	if err := c.doLegacyGitHubJSON(ctx, "/v1/adapters/github-runner/registrations", req, &out); err != nil {
		return githubRunnerRegistration{}, err
	}
	return out.Registration, nil
}

func (c *computeClient) bridgeGitHubRunnerJob(ctx context.Context, req githubRunnerJobRequest) (protocol.Task, error) {
	var out struct {
		Task protocol.Task `json:"task"`
	}
	if err := c.doLegacyGitHubJSON(ctx, "/v1/adapters/github-runner/jobs", req, &out); err != nil {
		return protocol.Task{}, err
	}
	return out.Task, nil
}

// Only the two existing fixed compatibility endpoints call this adapter.
// Do not add new provider routes or generic control methods here.
func (c *computeClient) doLegacyGitHubJSON(ctx context.Context, path string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return errors.New("encode legacy GitHub request")
	}
	endpoint := c.legacyBase.JoinPath(strings.TrimPrefix(path, "/"))
	endpoint.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return errors.New("create legacy GitHub request")
	}
	req.Header.Set("Content-Type", "application/json")
	if c.legacyToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.legacyToken)
	}
	resp, err := c.legacyHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("legacy GitHub request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return protocol.StatusError{Method: http.MethodPost, Path: path, StatusCode: resp.StatusCode}
	}
	const limit = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return errors.New("legacy GitHub response exceeds bound or cannot be read")
	}
	return protocol.DecodeStrict(bytes.NewReader(raw), out)
}
