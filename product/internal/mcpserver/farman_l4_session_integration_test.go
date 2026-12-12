package mcpserver

import (
    "context"
    "encoding/json"
    "errors"
    "os"
    "strings"
    "sync/atomic"
    "testing"
    "time"

    "github.com/google/uuid"
    "github.com/modelcontextprotocol/go-sdk/mcp"
    "github.com/p1ngu/rmm/internal/config"
    "github.com/p1ngu/rmm/internal/jobs"
    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
    "github.com/p1ngu/rmm/internal/store"
    "github.com/p1ngu/rmm/internal/store/storetest"
)

// Transport stub answers only a built-in, read-only system query. No shell,
// code execution or real-device interaction is present in this fixture.
type l4MCPFixtureSender struct {
    service *jobs.Service
    count atomic.Int32
}
func (s *l4MCPFixtureSender) Send(id string,frame []byte)bool{
    var env protocol.Envelope
    var job protocol.JobMsg
    var req protocol.DeviceQueryRequest
    if json.Unmarshal(frame,&env)!=nil||env.Type!=protocol.MsgJob||
        json.Unmarshal(env.Data,&job)!=nil||job.Type!=models.JobDeviceQuery||
        job.Shell!=""||json.Unmarshal([]byte(job.Script),&req)!=nil||req.Query!="system"||len(req.Params)!=0 {
        return false
    }
    s.count.Add(1)
    go func(){
        _=s.service.OnResult(context.Background(),id,protocol.JobResultMsg{JobID:job.JobID,Success:true,ExitCode:0,Stdout:`{"execution_identity":{"is_root":false}}`})
    }()
    return true
}
func TestFarmanL4MCPSessionLifecycle(t *testing.T){
    url:=os.Getenv("RMM_TEST_DATABASE_URL");if url==""{t.Skip("database required")}
    ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
    st:=storetest.NewSchema(t,"mcp_l4_session",url)
    must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
    user,err:=st.CreateUserWithScopes(ctx,"recipient","hash",models.RoleTech,nil);must(err)
    owner:=uuid.NewString()
    agent,err:=st.CreateAgent(ctx,"fixture","linux","amd64","0.13.3","token",nil,nil);must(err)
    must(st.SetAgentStatus(ctx,agent.ID,models.AgentOnline))
    _,err=st.SetL4Environment(ctx,agent.ID,"lab",owner);must(err)
    _,err=st.SetL4Enabled(ctx,agent.ID,true,owner);must(err)
    grant,err:=st.IssueL4IdentityGrant(ctx,agent.ID,user.ID,owner,30);must(err)
    sender:=&l4MCPFixtureSender{}
    js:=jobs.New(st,sender);sender.service=js
    id:=Identity{Actor:user.ID,Principal:"fixture",Permissions:map[string]bool{
        models.PermMCPUse:true,models.PermDevicesView:true,models.PermMCPAutonomyQuery:true,
    }}
    var state atomic.Int32
    server:=buildServer(st,js,nil,&config.Config{},id,func(context.Context)(Identity,error){
        switch state.Load(){
        case 1:
            limited:=id
            limited.Permissions=map[string]bool{models.PermMCPUse:true,models.PermDevicesView:true}
            return limited,nil
        case 2:
            return Identity{},errors.New("credential withdrawn")
        default:return id,nil
        }
    })
    serverTransport,clientTransport:=mcp.NewInMemoryTransports()
    ss,err:=server.Connect(ctx,serverTransport,nil);must(err);defer ss.Close()
    client:=mcp.NewClient(&mcp.Implementation{Name:"farman-l4-test",Version:"1"},nil)
    session,err:=client.Connect(ctx,clientTransport,nil);must(err);defer session.Close()
    catalog,err:=session.ListTools(ctx,nil);must(err)
    found:=false
    for _,tool:=range catalog.Tools {
        if tool.Name=="query_device"{
            raw,err:=json.Marshal(tool.InputSchema);must(err)
            found=strings.Contains(string(raw),"l4_grant_id")
        }
    }
    if !found{t.Fatal("MCP schema missing grant selector")}
    args:=map[string]any{"agent_id":agent.ID,"query":"system","l4_grant_id":grant.ID}
    call:=func()string{return callText(t,ctx,session,"query_device",args)}
    out:=call()
    if !strings.Contains(out,`"status":"completed"`)||sender.count.Load()!=1{t.Fatal(out)}
    refuse:=func(){
        t.Helper()
        if out:=call();!strings.Contains(out,`"error"`)||sender.count.Load()!=1{t.Fatalf("unexpected dispatch %s",out)}
    }
    state.Store(1);refuse()
    state.Store(2);refuse()
    state.Store(0)
    ok,err:=st.RevokeL4GrantAudited(ctx,grant.ID,store.L4GrantScope{Principal:"mcp:"+user.ID,DeviceID:agent.ID,Environment:"lab"},owner)
    must(err);if !ok{t.Fatal("revoke")}
    refuse()
    js.DispatchPending(ctx,agent.ID)
    if sender.count.Load()!=1{t.Fatal("unexpected re-delivery")}
}
