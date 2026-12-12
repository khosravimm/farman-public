package ai

import (
 "context"
 "encoding/json"
 "strings"
 "github.com/p1ngu/rmm/internal/protocol"
 "testing"

 "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanWorkspaceRequiresFilePermission(t *testing.T) {
 for _,perms:=range []map[string]bool{nil,{models.PermDevicesView:true,models.PermMCPAutonomyQuery:true}} {
  got:=queryDevice(context.Background(),ToolContext{Permissions:perms,Channel:ChannelMCP},json.RawMessage(`{"agent_id":"not-a-real-device","query":"workspace_files"}`))
  if !strings.Contains(got.Output,"missing permission: devices.files"){t.Fatalf("unexpected result: %s",got.Output)}
 }
}

func TestFarmanWorkspacePathNormalization(t *testing.T) {
 for _,path:=range []string{".","sub","sub/nested","پوشه/زیر پوشه"} {
  req,err:=protocol.NormalizeDeviceQuery(protocol.DeviceQueryRequest{Query:"workspace_files",Params:map[string]string{"path":path}})
  if err!=nil || req.Params["path"]!=path {t.Fatalf("valid relative path %q: %v",path,err)}
 }
 for _,path:=range []string{"","..","sub/../other","/etc","C:/Windows","sub\\other","//host/share","sub ","sub//other",strings.Repeat("x",513)} {
  if _,err:=protocol.NormalizeDeviceQuery(protocol.DeviceQueryRequest{Query:"workspace_files",Params:map[string]string{"path":path}});err==nil {t.Errorf("accepted invalid path %q",path)}
 }
}
