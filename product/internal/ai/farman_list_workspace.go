package ai

import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 "strings"

 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
)

// Dedicated, metadata-only interface. Reuses the existing authorized query
// implementation rather than creating a new execution path.
var farmanWorkspaceListTool = Tool{Type:"function", Function:FunctionDef{
 Name:"list_workspace_files",
 Description:"List only names and kinds of entries in an owner-configured, metadata workspace on one device. The approved-action workspace is configured separately. An empty listing cannot verify a create or delete there. Relative path defaults to .; limit 1–32. Requires devices.view, devices.files and channel-specific query autonomy. No contents, writes, unrestricted filesystem access, or approval fallback.",
 Parameters:json.RawMessage(`{"type":"object","properties":{"agent_id":{"type":"string","minLength":1,"description":"target device id"},"path":{"type":"string","minLength":1,"maxLength":512,"description":"portable relative directory path; defaults to ."},"limit":{"type":"integer","minimum":1,"maximum":32,"description":"maximum number of entries; defaults to 20"}},"required":["agent_id"],"additionalProperties":false}`),
}}

type farmanWorkspaceListArgs struct {
 AgentID string `json:"agent_id"`
 Path *string `json:"path"`
 Limit *int `json:"limit"`
}

func farmanListWorkspaceFiles(ctx context.Context, tc ToolContext, raw json.RawMessage) ToolResult {
 // Unlike legacy internal contexts, missing permission maps never grant access.
 if tc.Permissions==nil || !tc.Permissions[models.PermDevicesView] {return errResult("missing permission: "+models.PermDevicesView)}
 if !tc.Permissions[models.PermDevicesFiles] {return errResult("missing permission: "+models.PermDevicesFiles)}
 if !tc.Permissions[autonomyPermission(tc.channel(),ClassDeviceQuery)] {return errResult("workspace query is not authorized for autonomous execution")}
 var in farmanWorkspaceListArgs
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(&in);err!=nil {return errResult("invalid workspace list arguments")}
 var trailing any
 if dec.Decode(&trailing)!=io.EOF {return errResult("invalid workspace list arguments")}
 if in.AgentID=="" || strings.TrimSpace(in.AgentID)!=in.AgentID || len(in.AgentID)>128 {return errResult("invalid device id")}
 params:=map[string]any{}
 if in.Path!=nil {params["path"]=*in.Path}
 if in.Limit!=nil {params["limit"]=*in.Limit}
 // Validate against the same closed protocol contract used by the legacy query.
 wire,_:=json.Marshal(map[string]any{"agent_id":in.AgentID,"query":"workspace_files","params":params})
 normalized:=map[string]string{}
 if in.Path!=nil {normalized["path"]=*in.Path}
 if in.Limit!=nil {b,_:=json.Marshal(*in.Limit);normalized["limit"]=string(b)}
 if _,err:=protocol.NormalizeDeviceQuery(protocol.DeviceQueryRequest{Query:"workspace_files",Params:normalized});err!=nil {return errResult(err.Error())}
 if tc.Store==nil || tc.Jobs==nil {return errResult("workspace query unavailable")}
 return queryDevice(ctx,tc,wire)
}
