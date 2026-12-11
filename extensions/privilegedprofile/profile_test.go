package privilegedprofile

import (
 "testing"
 "time"
)

func TestL4Policy(t *testing.T) {
 now:=time.Date(2026,12,10,0,0,0,0,time.UTC)
 grant:=func() Grant {return Grant{ID:"g1",Principal:"p1",DeviceID:"d1",Environment:"lab",ExpiresAt:now.Add(time.Hour),Operations:map[Operation]bool{ObserveIdentity:true,ReleasedRoutine:true}}}
 req:=func() Request{return Request{Principal:"p1",DeviceID:"d1",Environment:"lab",Operation:ReleasedRoutine,NativeAuthorized:true,NativeReleaseVerified:true,EffectiveIdentity:"root"}}
 cases:=[]struct{name string; change func(*Grant,*Request); allow bool; reason string}{
  {"root with explicit release",func(g *Grant,r *Request){},true,"explicit_grant_and_native_authorization"},
  {"system with explicit release",func(g *Grant,r *Request){r.EffectiveIdentity="system"},true,"explicit_grant_and_native_authorization"},
  {"identity observation",func(g *Grant,r *Request){r.Operation=ObserveIdentity;r.EffectiveIdentity="unknown";r.NativeReleaseVerified=false},true,"explicit_grant_and_native_authorization"},
  {"revoked",func(g *Grant,r *Request){g.Revoked=true},false,"inactive_grant"},
  {"expiry",func(g *Grant,r *Request){g.ExpiresAt=now},false,"inactive_grant"},
  {"wrong principal",func(g *Grant,r *Request){r.Principal="other"},false,"scope_denied"},
  {"wrong device",func(g *Grant,r *Request){r.DeviceID="other"},false,"scope_denied"},
  {"production denied",func(g *Grant,r *Request){g.Environment="production";r.Environment="production"},false,"environment_denied"},
  {"wrong environment",func(g *Grant,r *Request){r.Environment="development"},false,"environment_denied"},
  {"no native permission",func(g *Grant,r *Request){r.NativeAuthorized=false},false,"native_authorization_required"},
  {"unreleased",func(g *Grant,r *Request){r.NativeReleaseVerified=false},false,"native_release_required"},
  {"unknown identity",func(g *Grant,r *Request){r.EffectiveIdentity="unknown"},false,"privileged_identity_not_verified"},
  {"standard identity",func(g *Grant,r *Request){r.EffectiveIdentity="standard"},false,"privileged_identity_not_verified"},
  {"not granted",func(g *Grant,r *Request){delete(g.Operations,ReleasedRoutine)},false,"operation_denied"},
  {"unrecognized operation",func(g *Grant,r *Request){r.Operation=Operation("unknown");g.Operations[r.Operation]=true},false,"unsupported_operation"},
  {"missing grant",func(g *Grant,r *Request){g.ID=""},false,"missing_binding"},
 }
 for _,c:=range cases {t.Run(c.name,func(t *testing.T){g,r:=grant(),req();c.change(&g,&r); got:=Evaluate(g,r,now);if got.Allowed!=c.allow||got.Reason!=c.reason{t.Fatalf("got %+v",got)}})}
}
