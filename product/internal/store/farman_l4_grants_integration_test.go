package store

import (
 "context"
 "errors"
 "os"
 "testing"
 "time"
)

func TestFarmanL4NativeGrantLifecycle(t *testing.T) {
 u:=os.Getenv("RMM_TEST_DATABASE_URL")
 if u=="" {t.Skip("RMM_TEST_DATABASE_URL is not set")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
 defer cancel()
 st:=newIsolatedStore(t,"l4_native_grants",u)
 for _,id:=range []string{"g1","g2"} {
  principal:="p1";if id=="g2"{principal="p2"}
  _,err:=st.pool.Exec(ctx,`INSERT INTO farman_l4_grants(id,principal,device_id,environment,expires_at,operations)
  VALUES($1,$2,'d1','lab',clock_timestamp()+interval '1 hour','{"observe_identity":true}'::jsonb)`,id,principal)
  if err!=nil{t.Fatal(err)}
 }
 g,err:=st.GetL4Grant(ctx,"g1")
 if err!=nil||g.Principal!="p1"||g.RevokedAt!=nil||!g.Operations["observe_identity"]{t.Fatalf("invalid read: %+v %v",g,err)}
 rows,err:=st.ListL4Grants(ctx,"p1","d1")
 if err!=nil||len(rows)!=1||rows[0].ID!="g1"{t.Fatalf("scope mismatch: %+v %v",rows,err)}
 if _,err=st.ListL4Grants(ctx,"","d1");err==nil{t.Fatal("empty scope accepted")}
 if _,err=st.GetL4Grant(ctx,"missing");!errors.Is(err,ErrNotFound){t.Fatalf("missing grant: %v",err)}
 ok,err:=st.RevokeL4Grant(ctx,"g1")
 if err!=nil||!ok{t.Fatalf("revoke: %v %v",ok,err)}
 g,err=st.GetL4Grant(ctx,"g1")
 if err!=nil||g.RevokedAt==nil{t.Fatalf("revocation missing: %+v %v",g,err)}
 ok,err=st.RevokeL4Grant(ctx,"g1")
 if err!=nil||ok{t.Fatalf("repeated revoke: %v %v",ok,err)}
 other,err:=st.GetL4Grant(ctx,"g2")
 if err!=nil||other.RevokedAt!=nil{t.Fatalf("unrelated grant modified: %+v %v",other,err)}
}
