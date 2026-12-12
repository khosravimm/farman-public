package ai

import (
    "time"

    "github.com/p1ngu/rmm/internal/models"
)

// resultGrace is a display-only allowance for transport and result delivery.
// A stale observation is not an execution timeout or a terminal outcome.
const resultGrace = 30*time.Second

func addResultObservation(out map[string]any, j *models.Job, now time.Time) {
    if j==nil || j.UpdatedAt.IsZero() || j.UpdatedAt.After(now) {
        return
    }
    if j.Status!=models.JobSent && j.Status!=models.JobRunning {
        return
    }
    timeout,err:=models.NormalizeJobTimeout(j.TimeoutSec)
    if err!=nil {
        return
    }
    elapsed:=now.Sub(j.UpdatedAt)
    if elapsed < time.Duration(timeout)*time.Second+resultGrace {
        return
    }
    out["result_overdue"]=true
    out["result_wait_seconds"]=int64(elapsed/time.Second)
    out["result_note"]="No terminal result has been recorded since the last server state update. Execution and outcome are unconfirmed; inspect native job history or use the existing operator reconciliation workflow. Do not automatically replay this job."
}
