package store

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestFarmanL4AuditedRevocation(t *testing.T) {
	u := os.Getenv("RMM_TEST_DATABASE_URL")
	if u == "" { t.Skip("database required") }
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	st:=newIsolatedStore(t,"l4_audited_revoke",u)
	_,err:=st.pool.Exec(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
	VALUES ('g1','p1','d1','lab',now()+interval '1 hour','{"observe_identity":true}'),
	       ('g2','p1','d1','lab',now()+interval '1 hour','{"observe_identity":true}')`)
	if err!=nil{t.Fatal(err)}
	scope:=L4GrantScope{Principal:"p1",DeviceID:"d1",Environment:"lab"}
	wrong:=scope;wrong.DeviceID="d2"
	if ok,err:=st.RevokeL4GrantAudited(ctx,"g1",wrong,"owner");err!=nil||ok{t.Fatal("wrong scope",ok,err)}
	if ok,err:=st.RevokeL4GrantAudited(ctx,"g1",scope,"");err==nil||ok{t.Fatal("missing actor",ok,err)}
	for i:=0;i<2;i++{
		ok,err:=st.RevokeL4GrantAudited(ctx,"g1",scope,"owner")
		if err!=nil||ok!=(i==0){t.Fatal("revocation",i,ok,err)}
	}
	entries,total,err:=st.ListAudit(ctx,AuditFilter{Action:"farman.l4.grant.revoke",Target:"g1"})
	if err!=nil||total!=1||len(entries)!=1||entries[0].Actor!="owner"{t.Fatalf("audit: %+v %d %v",entries,total,err)}
	// Inject a failure only in this disposable schema; the grant update must roll back.
	_,err=st.pool.Exec(ctx,`ALTER TABLE audit_log ADD CONSTRAINT l4_test_reject_audit CHECK (target <> 'g2')`)
	if err!=nil{t.Fatal(err)}
	if ok,err:=st.RevokeL4GrantAudited(ctx,"g2",scope,"owner");err==nil||ok{t.Fatal("audit failure did not fail mutation")}
	g,err:=st.GetScopedL4Grant(ctx,"g2",scope)
	if err!=nil||g.RevokedAt!=nil{t.Fatalf("rollback failed: %+v %v",g,err)}
}
