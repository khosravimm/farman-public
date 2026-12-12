package ai

import (
 "context"
 "encoding/json"
 "errors"
 "strings"
 "testing"
 "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanDedicatedWorkspaceCatalog(t *testing.T) {
 name:="list_workspace_files"
 if c,ok:=ToolRiskClass(name);!ok||c!=ClassDeviceQuery {t.Fatal("wrong risk class")}
 has:=func(p map[string]bool)bool{for _,tool:=range ToolsForPermissions(p){if tool.Function.Name==name{return true}};return false}
 for _,p:=range []map[string]bool{{},{models.PermDevicesView:true},{models.PermDevicesFiles:true}} {if has(p){t.Fatal("workspace advertised without both permissions")}}
 if !has(map[string]bool{models.PermDevicesView:true,models.PermDevicesFiles:true}){t.Fatal("workspace missing")}
 var schema map[string]any
 if err:=json.Unmarshal(farmanWorkspaceListTool.Function.Parameters,&schema);err!=nil||schema["additionalProperties"]!=false{t.Fatal("invalid or open schema")}
 props:=schema["properties"].(map[string]any)
 if len(props)!=3||props["agent_id"]==nil||props["path"]==nil||props["limit"]==nil {t.Fatal("unexpected schema")}
}

func TestFarmanDedicatedWorkspaceAuthorization(t *testing.T) {
 ctx:=context.Background()
 raw:=json.RawMessage(`{"agent_id":"fixture"}`)
 for _,tc:=range []ToolContext{
  {},
  {Permissions:map[string]bool{models.PermDevicesView:true}},
  {Permissions:map[string]bool{models.PermDevicesView:true,models.PermDevicesFiles:true},Channel:ChannelMCP},
  {Permissions:map[string]bool{models.PermDevicesView:true,models.PermDevicesFiles:true,models.PermAIAutonomyQuery:true},Channel:ChannelMCP},
 }{
  got:=Execute(ctx,tc,"list_workspace_files",raw)
  if len(got.CreatedJobIDs)!=0||(!strings.Contains(got.Output,"missing permission")&&!strings.Contains(got.Output,"not authorized")){t.Fatalf("unexpected authorization: %s",got.Output)}
 }
 tc:=ToolContext{Authorize:func(context.Context)(ToolIdentity,error){return ToolIdentity{},errors.New("revoked")}}
 got:=Execute(ctx,tc,"list_workspace_files",raw)
 if !strings.Contains(got.Output,"authorization expired"){t.Fatal(got.Output)}
}

func TestFarmanDedicatedWorkspaceClosedArguments(t *testing.T){
 tc:=ToolContext{Channel:ChannelMCP,Permissions:map[string]bool{models.PermDevicesView:true,models.PermDevicesFiles:true,models.PermMCPAutonomyQuery:true}}
 for _,raw:=range []string{
 `{"agent_id":"fixture","path":"../outside"}`,
 `{"agent_id":"fixture","path":"/etc"}`,
 `{"agent_id":"fixture","path":"C:/Windows"}`,
 `{"agent_id":"fixture","limit":33}`,
 `{"agent_id":"fixture","limit":0}`,
 `{"agent_id":"fixture","limit":1.2}`,
 `{"agent_id":"fixture","content":"sample"}`,
 `{"agent_id":"fixture","query":"system"}`,
 `{"agent_id":"fixture"} {}`,
 `{}`,
 }{
  got:=Execute(context.Background(),tc,"list_workspace_files",json.RawMessage(raw))
  if len(got.CreatedJobIDs)!=0||!strings.Contains(got.Output,"error")||strings.Contains(got.Output,"query unavailable"){t.Fatalf("invalid input reached storage: %s: %s",raw,got.Output)}
 }
 got:=Execute(context.Background(),tc,"list_workspace_files",json.RawMessage(`{"agent_id":"fixture","path":"sub","limit":1}`))
 if !strings.Contains(got.Output,"workspace query unavailable"){t.Fatal(got.Output)}
}
