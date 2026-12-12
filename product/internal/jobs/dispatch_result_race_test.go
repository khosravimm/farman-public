package jobs

import (
    "context"
    "encoding/json"
    "testing"

    "github.com/p1ngu/rmm/internal/models"
    "github.com/p1ngu/rmm/internal/protocol"
    "github.com/p1ngu/rmm/internal/store"
)

// A deterministic synchronous callback reproduces result-before-send-status
// without sleeps or probabilistic scheduling.
type immediateResultSender struct {
    deliver func(string,[]byte)
}
func (s immediateResultSender) Send(id string, frame []byte) bool {
    s.deliver(id,frame)
    return true
}

func TestDispatchDoesNotOverwriteImmediateResult(t *testing.T) {
    for _, autonomous:=range []bool{false,true}{
        ctx:=context.Background()
        f:=&autonomousFakeStore{fakeStore:newFakeStore()}
        var svc *Service
        svc=New(f,immediateResultSender{deliver:func(id string,frame []byte){
            // Exactly one fixture job exists at the point of final delivery.
            for jobID:=range f.jobs{
                if err:=svc.OnResult(ctx,id,protocol.JobResultMsg{JobID:jobID,Success:true,ExitCode:0,Stdout:"verified"});err!=nil{
                    t.Fatal(err)
                }
            }
        }})
        var j *models.Job
        var err error
        if autonomous{
            raw,_:=json.Marshal(protocol.DeviceQueryRequest{Query:"system"})
            j,err=svc.StartAutonomous(ctx,&models.Job{AgentID:"a1",CreatedBy:"test",Type:models.JobDeviceQuery,Autonomy:models.AutonomyQuery,Script:string(raw)},"native test","",store.AutonomyLimits{})
        }else{
            j,err=svc.Propose(ctx,"a1","bash","echo verified","test","owner",false)
        }
        if err!=nil{t.Fatal(err)}
        if j.Status!=models.JobCompleted||j.ExitCode==nil||*j.ExitCode!=0||j.Stdout!="verified"{
            t.Fatalf("autonomous=%v: result overwritten: %+v",autonomous,j)
        }
    }
}
