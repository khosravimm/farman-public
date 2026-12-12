package ai

import (
    "context"
    "encoding/json"
    "os"
    "strings"
    "testing"
    "time"

    "github.com/google/uuid"
    "github.com/jackc/pgx/v5"
    "github.com/p1ngu/rmm/internal/jobs"
    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
    "github.com/p1ngu/rmm/internal/store"
    "github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanGrantBoundIdentityObservation(t *testing.T) {
    url:=os.Getenv("RMM_TEST_DATABASE_URL");if url==""{t.Skip("database required")}
    ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
    st,fixtureURL:=storetest.NewSchemaWithURL(t,"l4_observe",url)
    must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
    user,err:=st.CreateUserWithScopes(ctx,"recipient","hash",models.RoleTech,nil);must(err)
    other,err:=st.CreateUserWithScopes(ctx,"other","hash",models.RoleTech,nil);must(err)
    owner:=uuid.NewString()
    agent,err:=st.CreateAgent(ctx,"identity-fixture","linux","amd64","0.13.3","token",nil,nil);must(err)
    must(st.SetAgentStatus(ctx,agent.ID,models.AgentOnline))
    _,err=st.SetL4Environment(ctx,agent.ID,"lab",owner);must(err)
    _,err=st.SetL4Enabled(ctx,agent.ID,true,owner);must(err)
    g,err:=st.IssueL4IdentityGrant(ctx,agent.ID,user.ID,owner,30);must(err)
    stub:=&agentStub{reply:func(msg protocol.JobMsg)protocol.JobResultMsg{
        return protocol.JobResultMsg{Success:true,ExitCode:0,Stdout:`{"execution_identity":{"is_root":false}}`}
    }}
    js:=jobs.New(st,stub);stub.js=js
    tc:=ToolContext{Store:st,Jobs:js,Actor:"mcp:"+user.ID,Channel:ChannelMCP,Permissions:map[string]bool{models.PermDevicesView:true,models.PermMCPAutonomyQuery:true}}
    args:=func(id string)map[string]any{return map[string]any{"agent_id":agent.ID,"query":"system","l4_grant_id":id}}
    refuse:=func(c ToolContext,a map[string]any){
        t.Helper();before:=len(stub.dispatched())
        out:=callTool(t,c,"query_device",a)
        if out["error"]==nil||len(stub.dispatched())!=before{t.Fatalf("not refused: %v",out)}
    }
    wrong:=tc;wrong.Actor="mcp:"+other.ID;refuse(wrong,args(g.ID))
    wrong=tc;wrong.Permissions=map[string]bool{models.PermDevicesView:true};refuse(wrong,args(g.ID))
    wrong=tc;wrong.Channel=ChannelChat;refuse(wrong,args(g.ID))
    wrong=tc;wrong.ScopeUserID=uuid.NewString();refuse(wrong,args(g.ID))
    client,err:=st.CreateClient(ctx,"other-tenant");must(err)
    scopedUser,err:=st.CreateUserWithScopes(ctx,"scoped","hash",models.RoleTech,[]models.UserScope{{ScopeType:models.ScopeClient,ScopeID:client.ID}});must(err)
    scopedGrant,err:=st.IssueL4IdentityGrant(ctx,agent.ID,scopedUser.ID,owner,30);must(err)
    wrong=tc;wrong.Actor="mcp:"+scopedUser.ID;wrong.ScopeUserID=scopedUser.ID;refuse(wrong,args(scopedGrant.ID))
    wrong.ScopeUserID="";refuse(wrong,args(scopedGrant.ID))
    refuse(tc,args(uuid.NewString()))
    bad:=args(g.ID);bad["query"]="disk";refuse(tc,bad)
    bad=args(g.ID);bad["l4_grant_id"]=nil;refuse(tc,bad)
    must(st.UpsertAppSetting(ctx,"ai.autonomy_paused","true",false));refuse(tc,args(g.ID))
    must(st.UpsertAppSetting(ctx,"ai.autonomy_paused","false",false))
    out:=callTool(t,tc,"query_device",args(g.ID))
    if out["status"]!=models.JobCompleted||out["ran_automatically"]!=true{t.Fatalf("positive: %v",out)}
    id,ok:=out["job_id"].(string);if !ok{t.Fatal(out)}
    j,err:=st.GetJob(ctx,id);must(err)
    if j.CreatedBy!="mcp:"+user.ID||j.Type!=models.JobDeviceQuery||j.Autonomy!=models.AutonomyQuery||j.RequiresApproval{t.Fatalf("job: %+v",j)}
    sent:=stub.dispatched()
    if len(sent)!=1||sent[0].Shell!=""||sent[0].Type!=models.JobDeviceQuery||len(sent[0].Params)!=0{t.Fatalf("frames: %+v",sent)}
    var req protocol.DeviceQueryRequest;must(json.Unmarshal([]byte(sent[0].Script),&req))
    if req.Query!="system"||len(req.Params)!=0{t.Fatal(req)}
    rows,_,err:=st.ListAudit(ctx,store.AuditFilter{Action:"job.autonomous",Target:id});must(err)
    if len(rows)!=1||!strings.Contains(string(rows[0].Detail),g.ID){t.Fatalf("audit: %+v",rows)}
    conn,err:=pgx.Connect(ctx,fixtureURL);must(err);defer conn.Close(context.Background())
    _,err=conn.Exec(ctx,`UPDATE farman_l4_grants SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1`,g.ID);must(err)
    refuse(tc,args(g.ID))
    g2,err:=st.IssueL4IdentityGrant(ctx,agent.ID,user.ID,owner,30);must(err)
    scope:=store.L4GrantScope{Principal:"mcp:"+user.ID,DeviceID:agent.ID,Environment:"lab"}
    ok,err=st.RevokeL4GrantAudited(ctx,g2.ID,scope,owner);must(err);if !ok{t.Fatal("revoke")}
    refuse(tc,args(g2.ID))
    g3,err:=st.IssueL4IdentityGrant(ctx,agent.ID,user.ID,owner,30);must(err)
    _,err=st.SetL4Environment(ctx,agent.ID,"restricted",owner);must(err)
    refuse(tc,args(g3.ID))
    js.DispatchPending(ctx,agent.ID)
    if len(stub.dispatched())!=1{t.Fatal("denied job redelivered")}
}
