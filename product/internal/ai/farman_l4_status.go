package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/settings"
)

var farmanL4GrantStatusTool = Tool{Type: "function", Function: FunctionDef{
	Name: "list_l4_grant_status",
	Description: "Read-only L4 grant metadata for one exact principal and device, for unscoped administrators with existing devices.view, settings.manage and users.manage permissions. Returns grant status, authoritative device environment, operation names, expiration and inherited operational limits. Limits do not grant access. No routine contents, credentials, issuance or execution.",
	Parameters: json.RawMessage(`{"type":"object","properties":{"agent_id":{"type":"string","minLength":1,"maxLength":128},"principal":{"type":"string","minLength":1,"maxLength":512}},"required":["agent_id","principal"],"additionalProperties":false}`),
}}

func farmanL4StatusPermissions(perms map[string]bool) bool {
	return perms != nil && perms[models.PermDevicesView] &&
		perms[models.PermSettingsManage] && perms[models.PermUsersManage]
}

func farmanL4GrantStatus(ctx context.Context, tc ToolContext, raw json.RawMessage) ToolResult {
	if !farmanL4StatusPermissions(tc.Permissions) {
		return errResult("missing L4 status permissions")
	}
	if tc.ScopeUserID != "" {
		return errResult("scoped principals cannot inspect global L4 grants")
	}
	var in struct {
		AgentID string `json:"agent_id"`
		Principal string `json:"principal"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return errResult("invalid L4 status arguments")
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF ||
		strings.TrimSpace(in.AgentID) == "" || len(in.AgentID) > 128 ||
		strings.TrimSpace(in.Principal) == "" || len(in.Principal) > 512 {
		return errResult("invalid L4 status arguments")
	}
	if tc.Store == nil {
		return errResult("L4 grant status unavailable")
	}
	agent, err := tc.Store.GetAgent(ctx, in.AgentID)
	if err != nil {
		return errResult("device unavailable")
	}
	grants, truncated, err := tc.Store.ListL4GrantStatuses(ctx, in.Principal, in.AgentID)
	if err != nil {
		return errResult("L4 grant status unavailable")
	}
	env, err := tc.Store.GetL4Environment(ctx, in.AgentID)
	if err != nil {
		return errResult("L4 device environment unavailable")
	}
	// Operational policy is descriptive only. A failed policy lookup must
	// neither invent defaults nor hide the grants needed for revocation.
	out := map[string]any{"grants": grants, "truncated": truncated, "device_environment": env}
	policy, err := settings.FarmanOperationalForDevice(ctx, tc.Store, tc.Config, agent)
	if err != nil {
		out["operational_policy_error"] = "operational settings unavailable"
	} else {
		out["operational_policy"] = policy
	}
	return jsonResult(out, nil)
}
