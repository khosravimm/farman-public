package ai
import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
 "github.com/p1ngu/rmm/internal/store"
)
var farmanWorkspaceActionTool=Tool{Type:"function",Function:FunctionDef{
 Name:"propose_workspace_action",
 Description:"Propose one typed operation within an approved-action workspace configured independently of list_workspace_files. Verify content in this same workspace. An active exact OAuth-client/owner/device L4 direct_execute grant executes the native file action immediately; otherwise a human must approve in the native console. No shell, no general filesystem access, no overwrite or recursive deletion. Content is limited to 4096 UTF-8 bytes; copy/remove require expected SHA-256.",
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
 // REC-04B: reuse the existing typed native file provider and the
 // existing job/agent transport. No shell and no parallel authorization.
 if tc.channel()==ChannelMCP && tc.ClientID!="" {
  grant,grantErr:=tc.Store.ResolveL4DirectGrant(ctx,tc.principal(),tc.ClientID,in.AgentID)
  if grantErr==nil {
   if tc.Permissions==nil||!tc.Permissions[models.PermMCPAutonomyRun] {
    return errResult("missing permission: "+models.PermMCPAutonomyRun)
   }
   if allowed,why:=tc.autonomyDecision(ctx,ClassDirect);!allowed {
    return errResult("L4 native file operation unavailable: "+why)
   }
   agent,err:=tc.Store.GetAgent(ctx,in.AgentID)
   if err!=nil||agent.Status!=models.AgentOnline {
    return errResult("L4 native file target is offline")
   }
   content,err:=json.Marshal(in.Action)
   if err!=nil{return errResult("invalid native file action")}
   binding:=store.L4DirectDispatchBinding{
    GrantID:grant.ID,ClientID:tc.ClientID,
    Scope:store.L4GrantScope{Principal:tc.principal(),DeviceID:in.AgentID,Environment:grant.Environment},
   }
   job,err:=tc.Jobs.StartL4Direct(ctx,&models.Job{
    AgentID:in.AgentID,Type:protocol.JobTypeWorkspaceAction,
    Description:"L4 native workspace action: "+in.Operation,
    Script:string(content),TimeoutSec:60,CreatedBy:tc.principal(),
    Autonomy:models.AutonomyDirect,
   },"L4 native file grant "+grant.ID,directLimits,binding)
   if err!=nil{return errResult(err.Error())}
   return autonomousResult(ctx,tc,job,"L4 native file: "+in.Operation)
  }
 }
 j,err:=tc.Jobs.ProposeWorkspaceAction(ctx,in.AgentID,in.Action,tc.principal())
 if err!=nil{return errResult(err.Error())}
 return awaitingApproval(j.ID,"typed workspace actions always require native human review",60)
}
