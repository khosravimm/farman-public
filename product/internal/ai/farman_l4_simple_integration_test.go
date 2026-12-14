package ai

import (
 "context"
 "os"
 "testing"
 "time"

 "github.com/google/uuid"
 "github.com/p1ngu/rmm/internal/jobs"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
 "github.com/p1ngu/rmm/internal/store"
 "github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanL4SimpleOwnerPolicyEndToEnd(t *testing.T){
 databaseURL:=os.Getenv("RMM_TEST_DATABASE_URL")
 if databaseURL==""{t.Skip("isolated database required")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 st,_:=storetest.NewSchemaWithURL(t,"ai_l4_simple",databaseURL)
 owner,e:=st.CreateUserWithScopes(ctx,"l4-owner","hash",models.RoleAdmin,nil);if e!=nil{t.Fatal(e)}
 user,e:=st.CreateUserWithScopes(ctx,"l4-operator","hash",models.RoleAdmin,nil);if e!=nil{t.Fatal(e)}
 client,e:=st.CreateClient(ctx,"l4-simple-client");if e!=nil{t.Fatal(e)}
 site,e:=st.CreateSite(ctx,client.ID,"l4-simple-site");if e!=nil{t.Fatal(e)}
 agent,e:=st.CreateAgent(ctx,"simple-target","linux","amd64",models.FarmanPagedQueryAgentVersion,"simple-token",&site.ID,nil);if e!=nil{t.Fatal(e)}
 if e=st.SetAgentStatus(ctx,agent.ID,models.AgentOnline);e!=nil{t.Fatal(e)}
 appID:=uuid.NewString()
 if e=st.CreateOAuthClientWithStatus(ctx,appID,"L4 Simple Test",[]string{"https://example.invalid/callback"},store.OAuthClientApproved);e!=nil{t.Fatal(e)}
 if _,e=st.SetL4Environment(ctx,agent.ID,"development",owner.ID);e!=nil{t.Fatal(e)}
 if _,e=st.SetL4Enabled(ctx,agent.ID,true,owner.ID);e!=nil{t.Fatal(e)}
 if e=st.UpsertAppSetting(ctx,"ai.autonomy_paused","false",false);e!=nil{t.Fatal(e)}
 hub:=&agentStub{reply:func(msg protocol.JobMsg) protocol.JobResultMsg{return protocol.JobResultMsg{Success:true,ExitCode:0,Stdout:"SIMPLE-L4-PASS"}}}
 js:=jobs.New(st,hub);hub.js=js
 tc:=ToolContext{Store:st,Jobs:js,Actor:"mcp:"+user.ID,ClientID:appID,ScopeUserID:user.ID,Channel:ChannelMCP,
  Permissions:map[string]bool{
   models.PermMCPUse:true,models.PermMCPAutonomyRun:true,
   models.PermDevicesView:true,models.PermDevicesTerminal:true,models.PermDevicesFiles:true,
   models.PermJobsCreate:true,models.PermJobsView:true,
  },
 }
 args:=map[string]any{"agent_id":agent.ID,"shell":"sh","script":"printf SIMPLE-L4-PASS","description":"simple user/device L4"}
 denied:=callTool(t,tc,"execute_l4",args)
 if denied["error"]==nil{t.Fatalf("default must remain deny: %v",denied)}
 // User selection alone is not sufficient: device checkbox is independent.
 if _,e=st.SetSimpleL4Users(ctx,[]string{user.ID},owner.ID);e!=nil{t.Fatal(e)}
 denied=callTool(t,tc,"execute_l4",args)
 if denied["error"]==nil{t.Fatalf("unconfigured device should deny: %v",denied)}
 policy,e:=st.SaveSimpleL4Device(ctx,agent.ID,store.SimpleL4DevicePolicy{Enabled:true,Unlimited:true},owner.ID)
 if e!=nil{t.Fatal(e)}
 if !policy.Unlimited||policy.ExpiresAt!=nil{t.Fatalf("unlimited policy mismatch: %+v",policy)}
 allowed:=callTool(t,tc,"execute_l4",args)
 if allowed["ran_automatically"]!=true||allowed["status"]!=models.JobCompleted{t.Fatalf("simple auto direct failed: %v",allowed)}
 // Same inherited Grant accepts the existing typed native provider.
 file:=callTool(t,tc,"propose_workspace_action",map[string]any{
  "agent_id":agent.ID,"operation":"mkdir","path":"simple-l4-test",
 })
 if file["ran_automatically"]!=true || file["status"]!=models.JobCompleted{t.Fatalf("native file direct failed: %v",file)}
 before:=len(hub.dispatched())
 // Removing the username must invalidate all previously minted direct grants.
 if _,e=st.SetSimpleL4Users(ctx,[]string{},owner.ID);e!=nil{t.Fatal(e)}
 denied=callTool(t,tc,"execute_l4",args)
 if denied["error"]==nil || len(hub.dispatched())!=before{t.Fatalf("removed user executed: %v",denied)}
 // Re-enable user but disable device: same authoritative denial.
 if _,e=st.SetSimpleL4Users(ctx,[]string{user.ID},owner.ID);e!=nil{t.Fatal(e)}
 if _,e=st.SetL4Enabled(ctx,agent.ID,false,owner.ID);e!=nil{t.Fatal(e)}
 if _,e=st.SaveSimpleL4Device(ctx,agent.ID,store.SimpleL4DevicePolicy{Enabled:false},owner.ID);e!=nil{t.Fatal(e)}
 denied=callTool(t,tc,"execute_l4",args)
 if denied["error"]==nil || len(hub.dispatched())!=before{t.Fatalf("disabled device executed: %v",denied)}
 // Finite policy has an actual timestamp; minted grant cannot outlive it.
 if _,e=st.SetL4Enabled(ctx,agent.ID,true,owner.ID);e!=nil{t.Fatal(e)}
 policy,e=st.SaveSimpleL4Device(ctx,agent.ID,store.SimpleL4DevicePolicy{Enabled:true,DurationMinutes:60},owner.ID)
 if e!=nil||policy.ExpiresAt==nil{t.Fatalf("finite policy invalid: %+v / %v",policy,e)}
 allowed=callTool(t,tc,"execute_l4",args)
 if allowed["ran_automatically"]!=true{t.Fatalf("finite policy auto-direct denied: %v",allowed)}
 grant,e:=st.ResolveL4DirectGrant(ctx,"mcp:"+user.ID,appID,agent.ID)
 if e!=nil||grant.ExpiresAt.After(policy.ExpiresAt.Add(time.Second)){t.Fatalf("grant exceeds device expiration: %+v / %v",grant,e)}
}
