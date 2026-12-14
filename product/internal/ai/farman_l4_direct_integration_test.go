package ai

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanL4DirectExecuteTool(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" { t.Skip("database required") }
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	st, _ := storetest.NewSchemaWithURL(t, "ai_l4_direct", url)
	if err := st.UpsertAppSetting(ctx, "ai.autonomy_paused", "false", false); err != nil { t.Fatal(err) }

	client, err := st.CreateClient(ctx, "direct-scope")
	if err != nil { t.Fatal(err) }
	site, err := st.CreateSite(ctx, client.ID, "direct-site")
	if err != nil { t.Fatal(err) }
	otherClient, err := st.CreateClient(ctx, "outside-scope")
	if err != nil { t.Fatal(err) }
	otherSite, err := st.CreateSite(ctx, otherClient.ID, "outside-site")
	if err != nil { t.Fatal(err) }

	user, err := st.CreateUserWithScopes(ctx, "direct-user", "hash", models.RoleAdmin,
		[]models.UserScope{{ScopeType: models.ScopeClient, ScopeID: client.ID}})
	if err != nil { t.Fatal(err) }
	owner, err := st.CreateUserWithScopes(ctx, "direct-owner", "hash", models.RoleAdmin, nil)
	if err != nil { t.Fatal(err) }

	agent, err := st.CreateAgent(ctx, "direct-agent", "linux", "amd64", "0.13.3-farman.7", "direct-token", &site.ID, nil)
	if err != nil { t.Fatal(err) }
	if err := st.SetAgentStatus(ctx, agent.ID, models.AgentOnline); err != nil { t.Fatal(err) }
	outside, err := st.CreateAgent(ctx, "outside-agent", "linux", "amd64", "0.13.3-farman.7", "outside-token", &otherSite.ID, nil)
	if err != nil { t.Fatal(err) }
	if err := st.SetAgentStatus(ctx, outside.ID, models.AgentOnline); err != nil { t.Fatal(err) }

	oauthClientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, oauthClientID, "ChatGPT REC-03", []string{"https://example.invalid/callback"}, store.OAuthClientApproved); err != nil {
		t.Fatal(err)
	}
	otherOAuthClientID := uuid.NewString()
	if err := st.CreateOAuthClientWithStatus(ctx, otherOAuthClientID, "Other MCP", []string{"https://example.invalid/other"}, store.OAuthClientApproved); err != nil {
		t.Fatal(err)
	}

	if _, err := st.SetL4Environment(ctx, agent.ID, "development", owner.ID); err != nil { t.Fatal(err) }
	if _, err := st.SetL4Enabled(ctx, agent.ID, true, owner.ID); err != nil { t.Fatal(err) }
	grant, err := st.IssueL4DirectGrant(ctx, agent.ID, user.ID, oauthClientID, owner.ID, 30)
	if err != nil { t.Fatal(err) }

	stub := &agentStub{reply: func(msg protocol.JobMsg) protocol.JobResultMsg {
		return protocol.JobResultMsg{Success: true, ExitCode: 0, Stdout: "REC03-DYNAMIC-OK"}
	}}
	js := jobs.New(st, stub)
	stub.js = js

	perms := map[string]bool{
		models.PermMCPUse: true,
		models.PermMCPAutonomyRun: true,
		models.PermDevicesView: true,
		models.PermDevicesTerminal: true,
		models.PermDevicesFiles: true,
		models.PermJobsCreate: true,
		models.PermJobsView: true,
	}
	tc := ToolContext{
		Store: st, Jobs: js,
		Actor: "mcp:" + user.ID, ClientID: oauthClientID,
		ScopeUserID: user.ID, Permissions: perms, Channel: ChannelMCP,
	}
	args := map[string]any{
		"agent_id": agent.ID,
		"shell": "sh",
		"script": "printf REC03-DYNAMIC-OK",
		"description": "REC-03 novel direct command",
		"timeout_sec": 30,
	}

	out := callTool(t, tc, "execute_l4", args)
	if out["ran_automatically"] != true || out["status"] != models.JobCompleted {
		t.Fatalf("direct execute result: %v", out)
	}
	deviceOutput, ok := out["device_output"].(map[string]any)
	if !ok {
		t.Fatalf("missing device_output: %v", out)
	}
	if got, _ := deviceOutput["stdout"].(string); !strings.Contains(got, "REC03-DYNAMIC-OK") {
		t.Fatalf("missing direct output: %v", out)
	}
	jobID, _ := out["job_id"].(string)
	if jobID == "" { t.Fatalf("missing job id: %v", out) }
	j, err := st.GetJob(ctx, jobID)
	if err != nil { t.Fatal(err) }
	if j.RequiresApproval || j.Autonomy != models.AutonomyDirect || j.ScriptID != nil ||
		j.CreatedBy != "mcp:"+user.ID || j.Script != "printf REC03-DYNAMIC-OK" {
		t.Fatalf("wrong direct job: %+v", j)
	}
	sent := stub.dispatched()
	if len(sent) != 1 || sent[0].Script != "printf REC03-DYNAMIC-OK" || sent[0].Shell != "sh" {
		t.Fatalf("wrong dispatch: %+v", sent)
	}

	// A client that cached the pre-REC-03 catalog may still call propose_script.
	// With the same active direct grant it must use the direct path, not create
	// an approval-gated job; without a grant the historical proposal path remains.
	// The compatibility ingress must resolve the same device operational policy
	// before it redirects into execute_l4. This catches the historical hidden
	// 600-second fallback when timeout_sec was omitted.
	operationalKey := "farman.operational_limits.device." + agent.ID
	if err := st.UpsertAppSetting(ctx, operationalKey, `{"autonomous_timeout_cap_seconds":0,"result_wait_seconds":30,"output_page_bytes":0,"job_output_capture_bytes":0}`, false); err != nil { t.Fatal(err) }
	compatArgs := map[string]any{
		"agent_id": agent.ID,
		"shell": "sh",
		"script": "printf REC03-COMPAT-OK",
		"description": "REC-03 legacy MCP compatibility ingress",
	}
	compat := callTool(t, tc, "propose_script", compatArgs)
	if compat["ran_automatically"] != true || compat["status"] != models.JobCompleted {
		t.Fatalf("compat direct result: %v", compat)
	}
	compatJobID, _ := compat["job_id"].(string)
	compatJob, err := st.GetJob(ctx, compatJobID)
	if err != nil { t.Fatal(err) }
	if compatJob.RequiresApproval || compatJob.Autonomy != models.AutonomyDirect || compatJob.ScriptID != nil ||
		compatJob.Script != "printf REC03-COMPAT-OK" || compatJob.TimeoutSec != 0 {
		t.Fatalf("compat path did not create direct job: %+v", compatJob)
	}
	sent = stub.dispatched()
	if len(sent) != 2 || sent[1].Script != "printf REC03-COMPAT-OK" || sent[1].Shell != "sh" {
		t.Fatalf("compat dispatch missing: %+v", sent)
	}
	if !sent[1].UnlimitedTimeout || sent[1].OutputCaptureBytes == nil || *sent[1].OutputCaptureBytes != 0 {
		t.Fatalf("unlimited operational policy not carried to agent: %+v", sent[1])
	}

	// Native REC-04B File MCP must reuse the existing typed agent provider and
	// grant-bound direct transaction, never fabricate a shell command.
	fileArgs := map[string]any{
		"agent_id": agent.ID, "operation": "mkdir", "path": "rec04-native",
	}
	fileOut := callTool(t, tc, "propose_workspace_action", fileArgs)
	if fileOut["ran_automatically"] != true || fileOut["status"] != models.JobCompleted {
		t.Fatalf("native L4 File action was not direct: %v", fileOut)
	}
	fileID, _ := fileOut["job_id"].(string)
	fileJob, err := st.GetJob(ctx, fileID)
	if err != nil { t.Fatal(err) }
	if fileJob.Type != protocol.JobTypeWorkspaceAction || fileJob.RequiresApproval ||
		fileJob.Autonomy != models.AutonomyDirect || fileJob.Shell != "" {
		t.Fatalf("native L4 file job invalid: %+v", fileJob)
	}
	sent = stub.dispatched()
	if len(sent) != 3 || sent[2].Type != protocol.JobTypeWorkspaceAction {
		t.Fatalf("native file provider did not receive typed job: %+v", sent)
	}

	audit, _, err := st.ListAudit(ctx, store.AuditFilter{Action: "job.autonomous", Target: jobID})
	if err != nil { t.Fatal(err) }
	if len(audit) != 1 || !strings.Contains(string(audit[0].Detail), grant.ID) || !strings.Contains(string(audit[0].Detail), oauthClientID) {
		t.Fatalf("direct audit missing grant/client: %+v", audit)
	}

	wrongClient := tc
	wrongClient.ClientID = otherOAuthClientID
	before := len(stub.dispatched())
	refused := callTool(t, wrongClient, "execute_l4", args)
	if refused["error"] == nil || len(stub.dispatched()) != before {
		t.Fatalf("wrong client was not refused before dispatch: %v", refused)
	}

	outsideArgs := map[string]any{
		"agent_id": outside.ID, "shell": "sh",
		"script": "printf SHOULD_NOT_RUN", "description": "out of scope",
	}
	refused = callTool(t, tc, "execute_l4", outsideArgs)
	if refused["error"] == nil || len(stub.dispatched()) != before {
		t.Fatalf("out-of-scope target was not refused before dispatch: %v", refused)
	}

	if err := st.UpsertAppSetting(ctx, "ai.autonomy_paused", "true", false); err != nil { t.Fatal(err) }
	refused = callTool(t, tc, "execute_l4", args)
	if refused["error"] == nil || len(stub.dispatched()) != before {
		t.Fatalf("paused direct execution was not refused: %v", refused)
	}
	if err := st.UpsertAppSetting(ctx, "ai.autonomy_paused", "false", false); err != nil { t.Fatal(err) }

	scope := store.L4GrantScope{Principal: "mcp:" + user.ID, DeviceID: agent.ID, Environment: "development"}
	ok, err = st.RevokeL4GrantAudited(ctx, grant.ID, scope, owner.ID)
	if err != nil || !ok { t.Fatalf("revoke: ok=%v err=%v", ok, err) }
	refused = callTool(t, tc, "execute_l4", args)
	if refused["error"] == nil || len(stub.dispatched()) != before {
		t.Fatalf("revoked direct grant was not refused: %v", refused)
	}

	// After revocation a native file request must not dispatch directly.
	fileBefore := len(stub.dispatched())
	fileFallback := callTool(t, tc, "propose_workspace_action", fileArgs)
	if fileFallback["status"] != models.JobAwaitingApproval {
		t.Fatalf("revoked file grant did not fall back to approval: %v", fileFallback)
	}
	if len(stub.dispatched()) != fileBefore {
		t.Fatalf("revoked file action reached agent: %+v", stub.dispatched())
	}

	fallback := callTool(t, tc, "propose_script", compatArgs)
	if fallback["status"] != models.JobAwaitingApproval {
		t.Fatalf("propose_script without active direct grant did not preserve approval path: %v", fallback)
	}
	fallbackJobID, _ := fallback["job_id"].(string)
	fallbackJob, err := st.GetJob(ctx, fallbackJobID)
	if err != nil { t.Fatal(err) }
	if !fallbackJob.RequiresApproval || fallbackJob.Autonomy == models.AutonomyDirect {
		t.Fatalf("fallback proposal lost approval semantics: %+v", fallbackJob)
	}
	if len(stub.dispatched()) != before {
		t.Fatalf("fallback proposal dispatched before approval: %+v", stub.dispatched())
	}
}
