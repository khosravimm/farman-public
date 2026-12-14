package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/settings"
	"github.com/p1ngu/rmm/internal/store"
)

var farmanL4DirectTool = Tool{Type: "function", Function: FunctionDef{
	Name:        "execute_l4",
	Description: "Execute novel dynamically generated script content directly on ONE explicitly delegated L4 device without per-command human approval. Available only to an authenticated OAuth MCP client and user principal with an active direct_execute grant for that exact client+principal+device. The grant is resolved server-side; do not supply a grant id. Existing role permissions, device scope, L4 environment, pause, operational limits, audit, result handling and revocation are rechecked before dispatch.",
	Parameters: json.RawMessage(`{"type":"object","properties":{
		"agent_id":{"type":"string","description":"exact target device id"},
		"shell":{"type":"string","enum":["bash","sh","powershell","cmd","python"],"description":"interpreter for this dynamically generated script"},
		"script":{"type":"string","minLength":1,"description":"novel script or command content to execute"},
		"description":{"type":"string","minLength":1,"maxLength":500,"description":"short audit-friendly purpose"},
		"timeout_sec":{"type":"integer","minimum":0,"description":"execution timeout in seconds; 0 means unlimited; owner Device/Group operational policy remains authoritative"}
	},"required":["agent_id","shell","script","description"],"additionalProperties":false}`),
}}

func farmanExecuteL4(ctx context.Context, tc ToolContext, raw json.RawMessage) ToolResult {
	if tc.channel() != ChannelMCP || strings.TrimSpace(tc.ClientID) == "" {
		return errResult("execute_l4 requires an authenticated OAuth MCP client")
	}
	for _, permission := range []string{models.PermMCPAutonomyRun, models.PermDevicesView, models.PermDevicesTerminal, models.PermJobsCreate} {
		if tc.Permissions == nil || !tc.Permissions[permission] {
			return errResult("missing permission: " + permission)
		}
	}
	allowed, why := tc.autonomyDecision(ctx, ClassDirect)
	if !allowed {
		return errResult("L4 direct execution is unavailable: " + why)
	}
	var in struct {
		AgentID     string                    `json:"agent_id"`
		Shell       string                    `json:"shell"`
		Script      string                    `json:"script"`
		Description string                    `json:"description"`
		TimeoutSec  models.OptionalTimeoutSec `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return errResult("invalid L4 direct arguments")
	}
	if strings.TrimSpace(in.AgentID) == "" || strings.TrimSpace(in.Script) == "" || strings.TrimSpace(in.Description) == "" {
		return errResult("agent_id, script and description are required")
	}
	if len(in.Script) > 256*1024 {
		return errResult("L4 direct script exceeds 256 KiB")
	}
	if !models.SupportedShell(in.Shell) {
		return errResult("unsupported shell")
	}
	if !tc.allows(ctx, in.AgentID) {
		return errResult("device is outside your access scope")
	}
	agent, err := tc.Store.GetAgent(ctx, in.AgentID)
	if err != nil {
		return errResult("device not found")
	}
	if agent.Status != models.AgentOnline {
		return errResult("the device is offline; direct L4 work never queues for later reconnect")
	}
	grant, err := tc.Store.ResolveL4DirectGrant(ctx, tc.principal(), tc.ClientID, in.AgentID)
	if err != nil {
		return errResult("no active direct_execute grant for this MCP client, principal and device")
	}
	resolved, err := settings.FarmanOperationalForDevice(ctx, tc.Store, tc.Config, agent)
	if err != nil {
		return errResult("operational settings unavailable")
	}
	defaultTimeout, err := farmanL4DefaultTimeout(resolved.Limits.AutonomousTimeoutCapSeconds)
	if err != nil {
		return errResult(err.Error())
	}
	timeout := in.TimeoutSec.Resolve(defaultTimeout)
	binding := store.L4DirectDispatchBinding{
		GrantID:  grant.ID,
		ClientID: tc.ClientID,
		Scope:    store.L4GrantScope{Principal: tc.principal(), DeviceID: in.AgentID, Environment: grant.Environment},
	}
	basis := fmt.Sprintf("L4 direct grant %s for OAuth client %s", grant.ID, tc.ClientID)
	j, err := tc.Jobs.StartL4Direct(ctx, &models.Job{
		AgentID:     in.AgentID,
		Type:        models.JobRunScript,
		Description: in.Description,
		Shell:       in.Shell,
		Script:      in.Script,
		TimeoutSec:  timeout,
		CreatedBy:   tc.principal(),
		Autonomy:    models.AutonomyDirect,
	}, basis, directLimits, binding)
	if err != nil {
		return errResult(err.Error())
	}
	return autonomousResult(ctx, tc, j, "L4 direct: "+in.Description)
}

func farmanL4DefaultTimeout(policyCap int) (int, error) {
	if policyCap == 0 {
		return 0, nil
	}
	if policyCap < models.MinJobTimeoutSec {
		return 0, fmt.Errorf("configured L4 timeout policy is below the execution minimum")
	}
	return policyCap, nil
}
