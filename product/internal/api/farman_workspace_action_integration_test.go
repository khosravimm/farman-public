package api

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "testing"
 "time"

 "github.com/google/uuid"
 "github.com/p1ngu/rmm/internal/ai"
 "github.com/p1ngu/rmm/internal/auth"
 "github.com/p1ngu/rmm/internal/config"
 "github.com/p1ngu/rmm/internal/hub"
 "github.com/p1ngu/rmm/internal/jobs"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
 "github.com/p1ngu/rmm/internal/remote"
)

func TestFarmanWorkspaceActionAuthorizationE2E(t *testing.T){
 url:=os.Getenv("RMM_TEST_DATABASE_URL");if url==""{t.Fatal("database required")}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 st:=newTestStore(t,url)
 must:=func(err error){t.Helper();if err!=nil{t.Fatal(err)}}
 must(st.Migrate(ctx))
 c1,e:=st.CreateClient(ctx,"workspace-one-"+uuid.NewString());must(e)
 c2,e:=st.CreateClient(ctx,"workspace-two-"+uuid.NewString());must(e)
 site1,e:=st.CreateSite(ctx,c1.ID,"HQ");must(e)
 site2,e:=st.CreateSite(ctx,c2.ID,"HQ");must(e)
 a,e:=st.CreateAgent(ctx,"workspace-a-"+uuid.NewString(),"linux","amd64","0.13.3-farman.4","tok-"+uuid.NewString(),&site1.ID,nil);must(e)
 b,e:=st.CreateAgent(ctx,"workspace-b-"+uuid.NewString(),"linux","amd64","0.13.3-farman.4","tok-"+uuid.NewString(),&site2.ID,nil);must(e)
 h:=hub.New();cfg:=&config.Config{APIRateLimit:100000,AllowUnapprovedJobs:true,SettingsEncryptionKey:"synthetic-workspace-test"}
 js:=jobs.New(st,h).WithSettings(cfg)
 chat:=ai.NewEngine(ai.NewClient("","",""),st,nil,nil,cfg)
 handler:=New(cfg,st,h,js,remote.NewManager(st,h,"","","",false,false),remote.NewRelay(),chat,nil,nil).Router()
 base:=[]string{models.PermDevicesView,models.PermJobsView,models.PermJobsCreate,models.PermJobsManage}
 full:=append(append([]string{},base...),models.PermDevicesFiles)
 type identity struct {uid,token string; role *models.Role}
 session:=func(perms []string,scope string)identity{
  t.Helper()
  name:="r_"+strings.ReplaceAll(uuid.NewString()[:8],"-","")
  role,e:=st.CreateRole(ctx,&models.Role{Key:name,Name:name,Permissions:perms});must(e)
  var scopes []models.UserScope
  if scope!=""{scopes=[]models.UserScope{{ScopeType:models.ScopeClient,ScopeID:scope}}}
  u,e:=st.CreateUserWithScopes(ctx,"u-"+uuid.NewString(),"hash",role.Key,scopes);must(e)
  token:=auth.NewToken();must(st.CreateSession(ctx,u.ID,auth.Hash(token),time.Now().Add(time.Hour)))
  return identity{u.ID,token,role}
 }
 manager:=session(full,c1.ID);noFiles:=session(base,"");other:=session(full,c2.ID)
 call:=func(who identity,method,path string)*httptest.ResponseRecorder{
  t.Helper();r:=httptest.NewRequest(method,path,nil);r.RemoteAddr="198.51.100.5:1234";r.Header.Set("Authorization","Bearer "+who.token);rec:=httptest.NewRecorder();handler.ServeHTTP(rec,r);return rec
 }
 expect:=func(who identity,method,path string,status int)*httptest.ResponseRecorder{
  t.Helper();r:=call(who,method,path);if r.Code!=status{t.Fatalf("%s %s: %d want %d: %s",method,path,r.Code,status,r.Body.String())};return r
 }
 tc:=ai.ToolContext{Store:st,Jobs:js,Actor:"fixture",ScopeUserID:manager.uid,Channel:ai.ChannelMCP,Permissions:map[string]bool{}}
 for _,p:=range full{tc.Permissions[p]=true}
 raw:=func(id string)json.RawMessage{b,_:=json.Marshal(map[string]any{"agent_id":id,"operation":"create_text","path":"synthetic.txt","text":"synthetic-public-test-marker"});return b}
 res:=ai.Execute(ctx,tc,"propose_workspace_action",raw(b.ID))
 if len(res.CreatedJobIDs)!=0||!strings.Contains(res.Output,"outside your access scope"){t.Fatal(res.Output)}
 denied:=tc;denied.Permissions=map[string]bool{}
 for _,p:=range base{denied.Permissions[p]=true}
 res=ai.Execute(ctx,denied,"propose_workspace_action",raw(a.ID))
 if len(res.CreatedJobIDs)!=0||!strings.Contains(res.Output,"missing permission"){t.Fatal(res.Output)}
 before,e:=st.ListJobs(ctx,a.ID,10);must(e);if len(before)!=0{t.Fatal("denied proposal created jobs")}
 before,e=st.ListJobs(ctx,b.ID,10);must(e);if len(before)!=0{t.Fatal("cross-tenant proposal created jobs")}
 res=ai.Execute(ctx,tc,"propose_workspace_action",raw(a.ID));if len(res.CreatedJobIDs)!=1{t.Fatal(res.Output)}
 id:=res.CreatedJobIDs[0];path:="/api/jobs/"+id
 j,e:=st.GetJob(ctx,id);must(e)
 if j.Type!=protocol.JobTypeWorkspaceAction||j.Status!=models.JobAwaitingApproval||!j.RequiresApproval||j.Autonomy!=""{t.Fatalf("proposal state %s",j.Status)}
 for _,who:=range []identity{noFiles,other}{
  expect(who,http.MethodGet,path,403)
  expect(who,http.MethodPost,path+"/approve",403)
  expect(who,http.MethodPost,path+"/cancel",403)
  r:=expect(who,http.MethodGet,"/api/jobs",200)
  if strings.Contains(r.Body.String(),id)||strings.Contains(r.Body.String(),"synthetic-public-test-marker"){t.Fatal("job list leaked")}
 }
 statusArgs,_:=json.Marshal(map[string]string{"job_id":id})
 for _,tool:=range []string{"get_job_status","cancel_job"}{
  r:=ai.Execute(ctx,denied,tool,statusArgs)
  if !strings.Contains(r.Output,"missing workspace file permission")||strings.Contains(r.Output,"synthetic-public-test-marker"){t.Fatalf("%s: %s",tool,r.Output)}
 }
 r:=ai.Execute(ctx,denied,"fleet_summary",json.RawMessage("{}"))
 if strings.Contains(r.Output,id){t.Fatal("summary leaked workspace job")}
 j,e=st.GetJob(ctx,id);must(e);if j.Status!=models.JobAwaitingApproval{t.Fatal("denial changed job")}
 expect(manager,http.MethodGet,path,200)
 expect(manager,http.MethodPost,path+"/approve",200)
 j,e=st.GetJob(ctx,id);must(e)
 // Hub is intentionally disconnected, so native approved job remains pending.
 if j.Status!=models.JobPending||j.ApprovedBy==nil{t.Fatalf("approved state: %s",j.Status)}
 must(js.OnResult(ctx,a.ID,protocol.JobResultMsg{JobID:id,Success:true,ExitCode:0,Stdout:"synthetic-public-result-marker"}))
 if r:=expect(manager,http.MethodGet,path,200);!strings.Contains(r.Body.String(),"synthetic-public-result-marker"){t.Fatal("result absent")}
 manager.role.Permissions=base
 _,e=st.UpdateRole(ctx,manager.role);must(e)
 expect(manager,http.MethodGet,path,403)
 if r:=expect(manager,http.MethodGet,"/api/jobs",200);strings.Contains(r.Body.String(),id)||strings.Contains(r.Body.String(),"synthetic-public-result-marker"){t.Fatal("revoked role leaked result")}
}
