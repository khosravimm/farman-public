package ai

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanGrantBoundReleasedRoutine(t *testing.T) {
	url:=os.Getenv("RMM_TEST_DATABASE_URL");if url==""{t.Skip("database required")}
	ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
	st:=storetest.NewSchema(t,"l4_routine",url)
	must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
	user,err:=st.CreateUserWithScopes(ctx,"routine-recipient","hash",models.RoleTech,nil);must(err)
	other,err:=st.CreateUserWithScopes(ctx,"other-recipient","hash",models.RoleTech,nil);must(err)
	admin,err:=st.CreateUserWithScopes(ctx,"native-owner","hash",models.RoleAdmin,nil);must(err)
	owner:=admin.ID
	a,err:=st.CreateAgent(ctx,"routine-fixture","windows","amd64","0.13.3","token",nil,nil);must(err)
	must(st.SetAgentStatus(ctx,a.ID,models.AgentOnline))
	_,err=st.SetL4Environment(ctx,a.ID,"lab",owner);must(err)
	sc,err:=st.CreateScript(ctx,&models.Script{Name:"fixed date",Shell:models.ShellPowerShell,Body:"Get-Date"});must(err)
	if _,err=st.IssueL4ReleasedRoutineGrant(ctx,a.ID,user.ID,sc.ID,owner,30);err==nil{t.Fatal("unreleased/disabled grant")}
	must(st.SetScriptAIRelease(ctx,sc.ID,owner,models.ScriptContentHash(sc.Shell,sc.Body,nil),sc.UpdatedAt))
	if _,err=st.IssueL4ReleasedRoutineGrant(ctx,a.ID,user.ID,sc.ID,owner,30);err==nil{t.Fatal("disabled grant")}
	_,err=st.SetL4Enabled(ctx,a.ID,true,owner);must(err)
	if _,err=st.IssueL4ReleasedRoutineGrant(ctx,a.ID,owner,sc.ID,"mcp:"+owner,30);err==nil{t.Fatal("MCP issuer accepted")}
	own,err:=st.IssueL4ReleasedRoutineGrant(ctx,a.ID,owner,sc.ID,owner,30);must(err)
	if own.ScriptID!=sc.ID||!own.Operations["released_routine"]{t.Fatal(own)}
	ownScope:=store.L4GrantScope{Principal:"mcp:"+owner,DeviceID:a.ID,Environment:"lab"}
	if ok,err:=st.RevokeL4GrantAudited(ctx,own.ID,ownScope,owner);err!=nil||!ok{t.Fatal(ok,err)}
	g,err:=st.IssueL4ReleasedRoutineGrant(ctx,a.ID,user.ID,sc.ID,owner,30);must(err)
	if g.ScriptID!=sc.ID || !g.Operations["released_routine"]{t.Fatal(g)}
	stub:=&agentStub{reply:func(msg protocol.JobMsg)protocol.JobResultMsg{return protocol.JobResultMsg{Success:true,ExitCode:0,Stdout:"fixture-ok"}}}
	js:=jobs.New(st,stub);stub.js=js
	tc:=ToolContext{Store:st,Jobs:js,Actor:"mcp:"+user.ID,Channel:ChannelMCP,Permissions:map[string]bool{
		models.PermDevicesView:true,models.PermScriptsView:true,models.PermJobsCreate:true,models.PermMCPAutonomyRun:true}}
	args:=map[string]any{"agent_id":a.ID,"script_id":sc.ID,"l4_grant_id":g.ID}
	refuse:=func(c ToolContext){t.Helper();before:=len(stub.dispatched());out:=callTool(t,c,"run_preapproved_action",args);if out["error"]==nil||len(stub.dispatched())!=before{t.Fatalf("unexpected execution: %v",out)}}
	wrong:=tc;wrong.Actor="mcp:"+other.ID;refuse(wrong)
	wrong=tc;wrong.Permissions=map[string]bool{models.PermJobsCreate:true,models.PermDevicesView:true,models.PermScriptsView:true};refuse(wrong)
	_,err=st.SetL4Enabled(ctx,a.ID,false,owner);must(err);refuse(tc)
	_,err=st.SetL4Enabled(ctx,a.ID,true,owner);must(err)
	out:=callTool(t,tc,"run_preapproved_action",args)
	if out["status"]!=models.JobCompleted||out["ran_automatically"]!=true{t.Fatal(out)}
	id,ok:=out["job_id"].(string);if !ok{t.Fatal(out)}
	j,err:=st.GetJob(ctx,id);must(err)
	if j.RequiresApproval||j.Autonomy!=models.AutonomyPreapproved||j.ScriptID==nil||*j.ScriptID!=sc.ID{t.Fatal(j)}
	rows,_,err:=st.ListAudit(ctx,store.AuditFilter{Action:"job.autonomous",Target:id});must(err)
	if len(rows)!=1||!strings.Contains(string(rows[0].Detail),g.ID){t.Fatal(rows)}
	scope:=store.L4GrantScope{Principal:"mcp:"+user.ID,DeviceID:a.ID,Environment:"lab"}
	ok,err=st.RevokeL4GrantAudited(ctx,g.ID,scope,owner);must(err);if !ok{t.Fatal("revoke")}
	refuse(tc)
	if len(stub.dispatched())!=1{t.Fatal("unexpected dispatch")}
}
