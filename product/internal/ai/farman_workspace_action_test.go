package ai
import (
 "context"
 "encoding/json"
 "strings"
 "testing"
 "github.com/p1ngu/rmm/internal/models"
)
func TestFarmanApprovedWorkspaceToolIsChange(t *testing.T){
 const name="propose_workspace_action"
 if c,ok:=ToolRiskClass(name);!ok||c!=ClassChange||autonomyPermission(ChannelMCP,c)!=""{t.Fatal("wrong action risk")}
 raw:=json.RawMessage(`{"agent_id":"fixture","operation":"mkdir","path":"synthetic"}`)
 for _,p:=range []map[string]bool{nil,{models.PermJobsCreate:true},{models.PermDevicesView:true,models.PermDevicesFiles:true}}{
  r:=Execute(context.Background(),ToolContext{Permissions:p,Channel:ChannelMCP},name,raw)
  if len(r.CreatedJobIDs)!=0||!strings.Contains(r.Output,"missing permission"){t.Fatal(r.Output)}
 }
 tc:=ToolContext{Permissions:map[string]bool{models.PermJobsCreate:true,models.PermDevicesView:true,models.PermDevicesFiles:true},Channel:ChannelMCP}
 for _,bad:=range []string{`{"agent_id":"fixture","operation":"read_text","path":"../escape"}`,`{"agent_id":"fixture","operation":"mkdir","path":"synthetic","root":"/"}`}{
  r:=Execute(context.Background(),tc,name,json.RawMessage(bad));if len(r.CreatedJobIDs)!=0||!strings.Contains(r.Output,"error")||strings.Contains(r.Output,"unavailable"){t.Fatal(r.Output)}
 }
 r:=Execute(context.Background(),tc,name,raw);if !strings.Contains(r.Output,"workspace action unavailable"){t.Fatal(r.Output)}
}
