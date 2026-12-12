package jobs

import (
    "context"
    "os"
    "sync"
    "testing"
    "time"

    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
    "github.com/p1ngu/rmm/internal/store"
    "github.com/p1ngu/rmm/internal/store/storetest"
)

func TestFarmanResultFinalizationIntegration(t *testing.T) {
    url:=os.Getenv("RMM_TEST_DATABASE_URL")
    if url==""{t.Skip("database required")}
    ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second);defer cancel()
    st:=storetest.NewSchema(t,"job_finalize",url)
    a,err:=st.CreateAgent(ctx,"fixture","linux","amd64","1.0.0","fixture",nil,nil)
    if err!=nil{t.Fatal(err)}
    newJob:=func(status string)*models.Job{
        t.Helper()
        j,err:=st.CreateJob(ctx,&models.Job{AgentID:a.ID,Type:models.JobDeviceQuery,Status:status,Description:"synthetic result",CreatedBy:"fixture"})
        if err!=nil{t.Fatal(err)}
        return j
    }
    t.Run("concurrent finalization",func(t *testing.T){
        j:=newJob(models.JobSent)
        var wg sync.WaitGroup
        wins:=make(chan bool,12)
        errs:=make(chan error,12)
        start:=make(chan struct{})
        for i:=0;i<12;i++{
            wg.Add(1)
            go func(i int){defer wg.Done();<-start
                status:=models.JobCompleted
                if i%2==1{status=models.JobFailed}
                ok,err:=st.FinalizeInFlightJob(ctx,j.ID,status,i,"fixture","")
                wins<-ok;errs<-err
            }(i)
        }
        close(start);wg.Wait();close(wins);close(errs)
        n:=0
        for err:=range errs{if err!=nil{t.Fatal(err)}}
        for ok:=range wins{if ok{n++}}
        if n!=1{t.Fatalf("winners=%d",n)}
        got,err:=st.GetJob(ctx,j.ID);if err!=nil{t.Fatal(err)}
        if got.ExitCode==nil||got.Stdout!="fixture"{t.Fatal(got)}
        code:=*got.ExitCode
        if (code%2==0)!=(got.Status==models.JobCompleted){t.Fatal("torn result")}
        ok,err:=st.FinalizeInFlightJob(ctx,j.ID,models.JobFailed,999,"late","")
        if err!=nil||ok{t.Fatalf("late result: %v %v",ok,err)}
        again,err:=st.GetJob(ctx,j.ID)
        if err!=nil||again.ExitCode==nil||*again.ExitCode!=code||again.Status!=got.Status{t.Fatal("terminal overwritten")}
    })
    t.Run("unapproved job cannot be finalized",func(t *testing.T){
        j:=newJob(models.JobAwaitingApproval)
        ok,err:=st.FinalizeInFlightJob(ctx,j.ID,models.JobCompleted,0,"unexpected","")
        if err!=nil||ok{t.Fatalf("unapproved result %v %v",ok,err)}
    })
    t.Run("native service concurrent duplicate",func(t *testing.T){
        j:=newJob(models.JobPending)
        svc:=New(st, resultTestSender{})
        var wg sync.WaitGroup
        errors:=make(chan error,8)
        for i:=0;i<8;i++{wg.Add(1);go func(){defer wg.Done()
            errors<-svc.OnResult(ctx,a.ID,protocol.JobResultMsg{JobID:j.ID,Success:true,ExitCode:0,Stdout:"fixture"})
        }()}
        wg.Wait();close(errors)
        for err:=range errors{if err!=nil{t.Fatal(err)}}
        // Audit list readback verifies that duplicate result frames produce
        // exactly one native result event.
        entries,total,err:=st.ListAudit(ctx,store.AuditFilter{Target:j.ID,Action:"job.result",Limit:100})
        if err!=nil{t.Fatal(err)}
        if len(entries)!=1||total!=1{t.Fatalf("result audit events=%d total=%d",len(entries),total)}
    })
}

type resultTestSender struct{}
func(resultTestSender) Send(string,[]byte)bool{return false}
