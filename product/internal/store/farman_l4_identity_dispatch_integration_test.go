package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/models"
)

func TestFarmanL4IdentityDispatchIntegration(t *testing.T) {
	u := os.Getenv("RMM_TEST_DATABASE_URL")
	if u == "" { t.Skip("database required") }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := newIsolatedStore(t, "l4_identity_dispatch", u)
	agent, err := st.CreateAgent(ctx,"l4-fixture","linux","amd64","test","token",nil,nil)
	if err!=nil {t.Fatal(err)}
	if _,err=st.SetL4Environment(ctx,agent.ID,"lab","owner");err!=nil {t.Fatal(err)}
	if _,err=st.SetL4Enabled(ctx,agent.ID,true,"owner");err!=nil {t.Fatal(err)}
	_, err = st.pool.Exec(ctx, `INSERT INTO farman_l4_grants
		(id,principal,device_id,environment,created_at,expires_at,revoked_at,operations)
		VALUES
		('active','p1',$1,'lab',now()-interval '2 hours',now()+interval '1 hour',NULL,'{"observe_identity":true}'),
		('expired','p1',$1,'lab',now()-interval '2 hours',now()-interval '1 hour',NULL,'{"observe_identity":true}'),
		('revoked','p1',$1,'lab',now()-interval '2 hours',now()+interval '1 hour',now(),'{"observe_identity":true}')`,agent.ID)
	if err != nil { t.Fatal(err) }
	job := &models.Job{CreatedBy:"p1",AgentID:agent.ID,Type:models.JobDeviceQuery,Autonomy:models.AutonomyQuery,Script:`{"query":"system"}`}
	binding := L4IdentityDispatchBinding{GrantID:"active",Scope:L4GrantScope{Principal:"p1",DeviceID:agent.ID,Environment:"lab"}}
	sends := 0
	send := func() bool { sends++; return true }
	for _, id := range []string{"missing","expired","revoked"} {
		b := binding; b.GrantID=id
		if sent, err := st.WithL4IdentityDispatch(ctx,job,b,send); err==nil || sent || sends!=0 {
			t.Fatalf("inactive grant dispatched: %s %v %v",id,sent,err)
		}
	}
	b := binding; b.Scope.Environment="development"
	if sent,err:=st.WithL4IdentityDispatch(ctx,job,b,send);err==nil||sent||sends!=0 {t.Fatal("wrong environment dispatched")}
	bad := *job; bad.Script=`{"query":"processes"}`
	if sent,err:=st.WithL4IdentityDispatch(ctx,&bad,binding,send);err==nil||sent||sends!=0 {t.Fatal("unrelated query dispatched")}
	if sent,err:=st.WithL4IdentityDispatch(ctx,job,binding,send);err!=nil||!sent||sends!=1 {t.Fatalf("valid dispatch: %v %v",sent,err)}
	if _,err:=st.SetL4Enabled(ctx,agent.ID,false,"owner");err!=nil {t.Fatal(err)}
	if sent,err:=st.WithL4IdentityDispatch(ctx,job,binding,send);err==nil||sent||sends!=1 {t.Fatal("disabled L4 dispatched")}
	if _,err:=st.SetL4Enabled(ctx,agent.ID,true,"owner");err!=nil {t.Fatal(err)}
	if err:=st.UpsertAppSetting(ctx,"ai.autonomy_paused","true",false);err!=nil {t.Fatal(err)}
	if sent,err:=st.WithL4IdentityDispatch(ctx,job,binding,send);err==nil||sent||sends!=1 {t.Fatal("native pause ignored")}
	if err:=st.UpsertAppSetting(ctx,"ai.autonomy_paused","false",false);err!=nil {t.Fatal(err)}

	entered,finish:=make(chan struct{}),make(chan struct{})
	done:=make(chan error,1)
	go func(){
		_,err:=st.WithL4IdentityDispatch(ctx,job,binding,func()bool{
			close(entered)
			select {case <-finish: case <-ctx.Done():}
			return true
		})
		done<-err
	}()
	select {case <-entered: case <-ctx.Done(): t.Fatal(ctx.Err())}
	revoked:=make(chan error,1)
	go func(){_,err:=st.RevokeScopedL4Grant(ctx,binding.GrantID,binding.Scope);revoked<-err}()
	select {
	case err:=<-revoked: close(finish);t.Fatalf("revocation completed inside dispatch boundary: %v",err)
	case <-time.After(100*time.Millisecond):
	}
	close(finish)
	if err:=<-done;err!=nil {t.Fatal(err)}
	if err:=<-revoked;err!=nil {t.Fatal(err)}
	if sent,err:=st.WithL4IdentityDispatch(ctx,job,binding,send);err==nil||sent||sends!=1 {t.Fatal("revoked grant dispatched")}
}
