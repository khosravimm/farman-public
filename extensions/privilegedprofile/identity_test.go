package privilegedprofile

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestRuntimeIdentityPolicy(t *testing.T){
 now:=time.Now()
 h:=strings.Repeat("a",64)
 g:=IdentityGrant{Grant:Grant{ID:"g",Principal:"mcp:scoped-user",DeviceID:"fixture",Environment:"lab",ExpiresAt:now.Add(time.Hour),Operations:map[Operation]bool{ObserveIdentity:true}},ScriptID:"identity-script",ReleaseHash:h}
 r:=IdentityRequest{Principal:g.Principal,DeviceID:g.DeviceID,Environment:"lab",ScriptID:g.ScriptID,ReleaseHash:h,NativeAuthorized:true,NativeReleaseVerified:true}
 p:=IdentityPolicy{Grants:[]IdentityGrant{g}}
 path:=filepath.Join(t.TempDir(),"policy.json")
 write:=func(p IdentityPolicy){t.Helper();b,e:=json.Marshal(p);if e!=nil{t.Fatal(e)};if e=os.WriteFile(path,b,0600);e!=nil{t.Fatal(e)}}
 load:=func()IdentityPolicy{t.Helper();x,e:=LoadIdentityPolicy(path);if e!=nil{t.Fatal(e)};return x}
 write(p)
 if d:=EvaluateIdentity(load(),r,now);!d.Allowed||d.GrantID!="g"{t.Fatal(d)}
 for _,f:=range []func(*IdentityRequest){
  func(x *IdentityRequest){x.Principal="mcp:other"},func(x *IdentityRequest){x.DeviceID="other"},func(x *IdentityRequest){x.ScriptID="other"},func(x *IdentityRequest){x.ReleaseHash=strings.Repeat("b",64)},func(x *IdentityRequest){x.Environment="production"},func(x *IdentityRequest){x.NativeAuthorized=false},func(x *IdentityRequest){x.NativeReleaseVerified=false},
 }{x:=r;f(&x);if d:=EvaluateIdentity(load(),x,now);d.Allowed{t.Fatal("allowed mismatched request",d)}}
 if d:=EvaluateIdentity(load(),r,g.ExpiresAt);d.Allowed{t.Fatal("expired grant accepted")}
 g.Revoked=true;write(IdentityPolicy{Grants:[]IdentityGrant{g}})
 if d:=EvaluateIdentity(load(),r,now);d.Allowed{t.Fatal("revocation not observed")}
 g.Revoked=false;g.ID="g2";write(IdentityPolicy{Grants:[]IdentityGrant{p.Grants[0],g}})
 if d:=EvaluateIdentity(load(),r,now);d.Allowed{t.Fatal("ambiguous grants accepted")}
 if e:=os.WriteFile(path,[]byte("{bad json"),0600);e!=nil{t.Fatal(e)}
 if _,e:=LoadIdentityPolicy(path);e==nil{t.Fatal("invalid policy accepted")}
 if _,e:=LoadIdentityPolicy("relative.json");e==nil{t.Fatal("relative path accepted")}
}
