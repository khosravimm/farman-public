package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

type l4IdentityFakeStore struct {
	*autonomousFakeStore
	calls int
	deny bool
}

func (f *l4IdentityFakeStore) WithL4IdentityDispatch(_ context.Context,j *models.Job,b store.L4IdentityDispatchBinding,send func()bool,_ ...time.Time)(bool,error){
	f.calls++
	if err:=store.ValidateL4IdentityJob(j,b);err!=nil{return false,err}
	if f.deny{return false,errors.New("grant revoked")}
	return send(),nil
}

func TestFarmanL4IdentityJobService(t *testing.T){
	binding:=store.L4IdentityDispatchBinding{GrantID:"g1",Scope:store.L4GrantScope{Principal:"p1",DeviceID:"a1",Environment:"lab"}}
	for _,deny:=range []bool{false,true}{
		f:=&l4IdentityFakeStore{autonomousFakeStore:&autonomousFakeStore{fakeStore:newFakeStore()},deny:deny}
		sender:=&recordingAutonomySender{}
		svc:=New(f,sender)
		j:=&models.Job{CreatedBy:"p1",AgentID:"a1",Type:models.JobDeviceQuery,Autonomy:models.AutonomyQuery,Script:`{"query":"system"}`}
		got,err:=svc.StartL4IdentityObservation(context.Background(),j,"native test",store.AutonomyLimits{},binding)
		if f.calls!=1 {t.Fatal("L4 dispatch was bypassed")}
		if deny {
			if err==nil||len(sender.frames)!=0 {t.Fatal("denied grant dispatched")}
			svc.DispatchPending(context.Background(),"a1")
			if len(sender.frames)!=0 {t.Fatal("denied L4 job redelivered")}
		} else if err!=nil||got.Status!=models.JobSent||len(sender.frames)!=1{
			t.Fatalf("valid dispatch: %+v %v",got,err)
		}
	}
	f:=&autonomousFakeStore{fakeStore:newFakeStore()}
	sender:=&recordingAutonomySender{}
	svc:=New(f,sender)
	j:=&models.Job{CreatedBy:"p1",AgentID:"a1",Type:models.JobDeviceQuery,Autonomy:models.AutonomyQuery,Script:`{"query":"system"}`}
	if _,err:=svc.StartL4IdentityObservation(context.Background(),j,"native test",store.AutonomyLimits{},binding);err==nil||len(f.jobs)!=0||len(sender.frames)!=0 {
		t.Fatal("missing L4 adapter did not fail closed")
	}
}
