package jobs
import (
 "context"
 "testing"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/protocol"
)
func TestFarmanWorkspaceActionApprovalLifecycle(t *testing.T){
 ctx:=context.Background();s,st,sender:=newSvc()
 action:=workspace.Action{Operation:"create_text",Path:"synthetic.txt",Text:"fixture"}
 st.versions["a1"]="0.13.3-farman.3"
 if _,err:=s.ProposeWorkspaceAction(ctx,"a1",action,"mcp:fixture");err==nil{t.Fatal("legacy accepted")}
 st.versions["a1"]=farmanWorkspaceActionVersion
 j,err:=s.ProposeWorkspaceAction(ctx,"a1",action,"mcp:fixture")
 if err!=nil||j.Status!=models.JobAwaitingApproval||!j.RequiresApproval||j.Type!=protocol.JobTypeWorkspaceAction||j.Autonomy!=""||sender.calls!=0{t.Fatalf("proposal: %+v %v",j,err)}
 s.dispatch(ctx,j)
 if sender.calls!=0{t.Fatal("dispatched unapproved")}
 j,err=s.Approve(ctx,j.ID,"owner")
 if err!=nil||j.Status!=models.JobSent||sender.calls!=1||!st.hasAudit("job.propose")||!st.hasAudit("job.approve"){t.Fatalf("approval: %+v %v",j,err)}
 if err:=s.OnResult(ctx,"a1",protocol.JobResultMsg{JobID:j.ID,Success:true,ExitCode:0,Stdout:"synthetic result"});err!=nil{t.Fatal(err)}
 j,err=st.GetJob(ctx,j.ID)
 if err!=nil||j.Status!=models.JobCompleted||!st.hasAudit("job.result"){t.Fatal("result not recorded")}
}
func TestFarmanWorkspaceActionDispatchGuards(t *testing.T){
 ctx:=context.Background();s,st,sender:=newSvc()
 st.versions["a1"]=farmanWorkspaceActionVersion
 j,err:=s.ProposeWorkspaceAction(ctx,"a1",workspace.Action{Operation:"mkdir",Path:"synthetic"},"mcp:fixture")
 if err!=nil{t.Fatal(err)}
 j.Status=models.JobPending
 s.dispatch(ctx,j)
 if sender.calls!=0{t.Fatal("pending without reviewer")}
 owner:="owner";j.ApprovedBy=&owner;j.Autonomy=models.AutonomyQuery;s.dispatch(ctx,j)
 if sender.calls!=0{t.Fatal("autonomous typed mutation")}
 j.Autonomy="";j.RequiresApproval=false;s.dispatch(ctx,j)
 if sender.calls!=0{t.Fatal("approval flag missing")}
 j.RequiresApproval=true;st.versions["a1"]="0.13.3-farman.3";s.dispatch(ctx,j)
 if sender.calls!=0{t.Fatal("stale incompatible agent")}
 if _,err:=s.ProposeWorkspaceAction(ctx,"a1",workspace.Action{Operation:"read_text",Path:"../outside"},"mcp:fixture");err==nil{t.Fatal("invalid path")}
}

func TestFarmanWorkspaceActionReviewedReleaseCompatibility(t *testing.T) {
 for _, tc := range []struct {version string; want bool}{
  {"0.13.3-farman.3",false}, {"0.13.3-farman.4",true}, {"0.13.3-farman.5",true},
  // The explicitly version-gated paging candidate was added by ec3af6c3dd1f.
  {"0.13.3-farman.5.lab.123456789abc",false}, {"0.13.3-farman.6",true},
  {"0.13.3-farman.6.lab.123456789abc",false}, {"0.13.3-farman.7",true},
  {"0.13.3-farman.7.lab.123456789abc",false}, {"",false},
 } {
  if got:=supportsFarmanWorkspaceAction(tc.version); got!=tc.want {t.Errorf("version %q: got %v, want %v",tc.version,got,tc.want)}
 }
}
