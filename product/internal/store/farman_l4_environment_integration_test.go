package store

import (
    "context"
    "os"
    "testing"
    "time"

    "github.com/p1ngu/rmm/internal/models"
)

func TestFarmanL4EnvironmentIntegration(t *testing.T) {
    u:=os.Getenv("RMM_TEST_DATABASE_URL")
    if u==""{t.Skip("database required")}
    ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
    st:=newIsolatedStore(t,"l4_environment",u)
    agent,err:=st.CreateAgent(ctx,"env-fixture","linux","amd64","test","token",nil,nil)
    if err!=nil{t.Fatal(err)}
    id:=agent.ID
    status,err:=st.GetL4Environment(ctx,id)
    if err!=nil||status.Assigned||status.Environment!="restricted"{t.Fatalf("default: %+v %v",status,err)}
    if _,err=st.SetL4Environment(ctx,id,"production","owner");err==nil{t.Fatal("invalid environment")}
    seed:=func(g string){
        t.Helper()
        _,err:=st.pool.Exec(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
            VALUES($1,'p1',$2,'lab',now()+interval '1 hour','{"observe_identity":true}')`,g,id)
        if err!=nil{t.Fatal(err)}
    }
    seed("old")
    scope:=L4GrantScope{Principal:"p1",DeviceID:id,Environment:"lab"}
    job:=&models.Job{CreatedBy:"p1",AgentID:id,Type:models.JobDeviceQuery,Autonomy:models.AutonomyQuery,Script:`{"query":"system"}`}
    check:=func(g string,want bool){
        t.Helper()
        called:=false
        sent,err:=st.WithL4IdentityDispatch(ctx,job,L4IdentityDispatchBinding{GrantID:g,Scope:scope},func()bool{called=true;return true})
        if sent!=want||called!=want||(err==nil)!=want{t.Fatalf("dispatch %s: %v %v %v",g,sent,called,err)}
    }
    check("old",false)
    set:=func(env string){
        t.Helper()
        got,err:=st.SetL4Environment(ctx,id,env,"owner")
        if err!=nil||!got.Assigned||got.Stale||got.Environment!=env{t.Fatalf("set %s: %+v %v",env,got,err)}
        if env=="lab"{if _,err:=st.SetL4Enabled(ctx,id,true,"owner");err!=nil{t.Fatal(err)}}
    }
    set("lab");check("old",false)
    seed("fresh");check("fresh",true)
    set("lab");check("fresh",true) // idempotence
    // Exercise the actual native site lifecycle, including move-away-and-back.
    client,err:=st.CreateClient(ctx,"l4 destination")
    if err!=nil{t.Fatal(err)}
    site,err:=st.CreateSite(ctx,client.ID,"l4 destination")
    if err!=nil{t.Fatal(err)}
    if err=st.SetAgentSite(ctx,id,&site.ID);err!=nil{t.Fatal(err)}
    check("fresh",false)
    if err=st.SetAgentSite(ctx,id,nil);err!=nil{t.Fatal(err)}
    status,err=st.GetL4Environment(ctx,id)
    if err!=nil||!status.Stale||status.Environment!="restricted"{t.Fatalf("stale: %+v %v",status,err)}
    check("fresh",false)
    set("lab");check("fresh",false)
    seed("next");check("next",true)
    set("restricted");check("next",false)
    set("lab");check("next",false)
    seed("race");check("race",true)
    entered,finish:=make(chan struct{}),make(chan struct{})
    sentDone:=make(chan error,1)
    go func(){_,err:=st.WithL4IdentityDispatch(ctx,job,L4IdentityDispatchBinding{GrantID:"race",Scope:scope},func()bool{
        close(entered);select{case <-finish:case <-ctx.Done():};return true
    });sentDone<-err}()
    select{case <-entered:case <-ctx.Done():t.Fatal(ctx.Err())}
    changeDone:=make(chan error,1)
    go func(){_,err:=st.SetL4Environment(ctx,id,"restricted","owner");changeDone<-err}()
    select{case err:=<-changeDone:close(finish);t.Fatalf("classification changed during dispatch: %v",err);case <-time.After(100*time.Millisecond):}
    close(finish)
    if err:=<-sentDone;err!=nil{t.Fatal(err)}
    if err:=<-changeDone;err!=nil{t.Fatal(err)}
    check("race",false)
    // Forced audit failure rolls back classification and revocation together.
    set("lab");seed("rollback");check("rollback",true)
    _,err=st.pool.Exec(ctx,`ALTER TABLE audit_log ADD CONSTRAINT l4_env_fail CHECK (action <> 'farman.l4.environment.set') NOT VALID`)
    if err!=nil{t.Fatal(err)}
    if _,err=st.SetL4Environment(ctx,id,"restricted","owner");err==nil{t.Fatal("audit failure ignored")}
    check("rollback",true)
}
