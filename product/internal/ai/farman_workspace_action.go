package ai
import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
 "github.com/p1ngu/rmm/internal/models"
)
var farmanWorkspaceActionTool=Tool{Type:"function",Function:FunctionDef{
 Name:"propose_workspace_action",
 Description:"Propose one typed operation within an explicitly configured non-sensitive workspace. A human must approve in the native console before it runs. No shell, no general filesystem access, no automatic execution, no overwrite or recursive deletion. Content is limited to 4096 UTF-8 bytes; copy/remove require expected SHA-256.",
 Parameters:json.RawMessage(`{"type":"object","properties":{"agent_id":{"type":"string","minLength":1},"operation":{"type":"string","enum":["mkdir","create_text","read_text","copy_file","remove_file","remove_empty_dir"]},"path":{"type":"string","minLength":1,"maxLength":512},"destination":{"type":"string","maxLength":512},"text":{"type":"string","maxLength":4096},"expected_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}},"required":["agent_id","operation","path"],"additionalProperties":false}`),
}}
func proposeFarmanWorkspaceAction(ctx context.Context,tc ToolContext,raw json.RawMessage)ToolResult{
 for _,p:=range []string{models.PermDevicesView,models.PermDevicesFiles,models.PermJobsCreate}{
  if tc.Permissions==nil||!tc.Permissions[p]{return errResult("missing permission: "+p)}
 }
 if len(raw)>32768{return errResult("workspace request too large")}
 var in struct{AgentID string `json:"agent_id"`;workspace.Action}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if dec.Decode(&in)!=nil{return errResult("invalid workspace action arguments")}
 var extra any;if dec.Decode(&extra)!=io.EOF{return errResult("invalid workspace action arguments")}
 if in.AgentID==""||len(in.AgentID)>128{return errResult("invalid device id")}
 if err:=workspace.ValidateAction(in.Action);err!=nil{return errResult(err.Error())}
 if tc.Store==nil||tc.Jobs==nil{return errResult("workspace action unavailable")}
 if !tc.allows(ctx,in.AgentID){return errResult("device is outside your access scope")}
 j,err:=tc.Jobs.ProposeWorkspaceAction(ctx,in.AgentID,in.Action,tc.principal())
 if err!=nil{return errResult(err.Error())}
 return awaitingApproval(j.ID,"typed workspace actions always require native human review",60)
}
