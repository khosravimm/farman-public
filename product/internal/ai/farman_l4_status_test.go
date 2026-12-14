package ai

import (
	"context"
	"encoding/json"
	"strings"
	"os"
	"github.com/p1ngu/rmm/internal/store/storetest"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

func TestFarmanL4StatusToolAuthorization(t *testing.T) {
	full := map[string]bool{models.PermDevicesView:true,models.PermSettingsManage:true,models.PermUsersManage:true}
	has := func(p map[string]bool) bool {
		for _, tool := range ToolsForPermissions(p) {
			if tool.Function.Name == "list_l4_grant_status" { return true }
		}
		return false
	}
	if !has(full) || has(map[string]bool{models.PermSettingsManage:true}) {
		t.Fatal("catalog permission mismatch")
	}
	valid := json.RawMessage(`{"agent_id":"d1","principal":"p1"}`)
	for _, tc := range []ToolContext{{},{Permissions:map[string]bool{}},{Permissions:full,ScopeUserID:"scoped"}} {
		got := Execute(context.Background(),tc,"list_l4_grant_status",valid)
		if !strings.Contains(got.Output,"error") || len(got.CreatedJobIDs)!=0 { t.Fatal(got) }
	}
	for _, raw := range []string{`{}`,`{"agent_id":"d1","principal":"p1","extra":true}`,`{"agent_id":"d1","principal":"p1"} {}`} {
		got:=Execute(context.Background(),ToolContext{Permissions:full},"list_l4_grant_status",json.RawMessage(raw))
		if !strings.Contains(got.Output,"invalid L4 status arguments") || len(got.CreatedJobIDs)!=0 { t.Fatal(got) }
	}
	got:=Execute(context.Background(),ToolContext{Permissions:full},"list_l4_grant_status",valid)
	if !strings.Contains(got.Output,"L4 grant status unavailable") || len(got.CreatedJobIDs)!=0 { t.Fatal(got) }
}

func TestFarmanL4StatusEnvironmentParity(t *testing.T) {
    u:=os.Getenv("RMM_TEST_DATABASE_URL")
    if u=="" {t.Skip("database required")}
    ctx:=context.Background()
    st:=storetest.NewSchema(t,"ai_l4_env",u)
    agent,err:=st.CreateAgent(ctx,"l4-env","linux","amd64","test","token",nil,nil)
    if err!=nil{t.Fatal(err)}
    full:=map[string]bool{models.PermDevicesView:true,models.PermSettingsManage:true,models.PermUsersManage:true}
    raw,err:=json.Marshal(map[string]string{"agent_id":agent.ID,"principal":"p1"})
    if err!=nil{t.Fatal(err)}
    check:=func(want string){
        t.Helper()
        got:=Execute(ctx,ToolContext{Store:st,Permissions:full},"list_l4_grant_status",raw)
        var out struct{ Policy struct{Source string `json:"source"`} `json:"operational_policy"`; DeviceEnvironment struct{ Environment string `json:"environment"` } `json:"device_environment"` }
        if err:=json.Unmarshal([]byte(got.Output),&out);err!=nil||out.Policy.Source!="default"||out.DeviceEnvironment.Environment!=want||len(got.CreatedJobIDs)!=0{
            t.Fatalf("status parity: %s %v",got.Output,err)
        }
    }
    check("restricted")
    if _,err=st.SetL4Environment(ctx,agent.ID,"lab","owner");err!=nil{t.Fatal(err)}
    check("lab")
}
