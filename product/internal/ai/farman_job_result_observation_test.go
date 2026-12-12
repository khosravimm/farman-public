package ai

import (
    "testing"
    "time"

    "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanOverdueJobObservation(t *testing.T) {
    now:=time.Date(2026,12,11,16,30,0,0,time.UTC)
    cases:=[]struct{name,status string; elapsed time.Duration; timeout int; want bool}{
        {"sent overdue",models.JobSent,61*time.Second,30,true},
        {"running overdue",models.JobRunning,60*time.Second,30,true},
        {"grace",models.JobSent,59*time.Second,30,false},
        {"pending",models.JobPending,time.Hour,30,false},
        {"approval",models.JobAwaitingApproval,time.Hour,30,false},
        {"complete",models.JobCompleted,time.Hour,30,false},
        {"failed",models.JobFailed,time.Hour,30,false},
        {"rejected",models.JobRejected,time.Hour,30,false},
        {"future",models.JobSent,-time.Minute,30,false},
        {"invalid timeout",models.JobSent,time.Hour,-1,false},
        {"legacy default",models.JobSent,631*time.Second,0,true},
    }
    for _,c:=range cases{t.Run(c.name,func(t *testing.T){
        j:=&models.Job{Status:c.status,TimeoutSec:c.timeout,UpdatedAt:now.Add(-c.elapsed)}
        out:=jobForModelAt(j,now)
        if (out["result_overdue"]==true)!=c.want{t.Fatalf("observation=%v",out)}
        if out["status"]!=c.status||j.Status!=c.status||out["exit_code"]!=nil{t.Fatal("invented result or mutated job")}
        if c.want && (out["result_note"]==nil||out["result_wait_seconds"]!=int64(c.elapsed/time.Second)){t.Fatal(out)}
    })}
    out:=jobForModelAt(&models.Job{Status:models.JobSent,TimeoutSec:30},now)
    if out["result_overdue"]!=nil{t.Fatal("missing timestamp reported as overdue")}
}
