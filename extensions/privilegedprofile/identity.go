package privilegedprofile

import (
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "time"
)

const MaxPolicyBytes = 64 * 1024

// The initial L4 runtime supports only identity observation through an
// already approved and hash-bound native release. It does not confer privilege.
type IdentityGrant struct {
 Grant
 ScriptID string
 ReleaseHash string
}

type IdentityPolicy struct {
 Grants []IdentityGrant
}

type IdentityRequest struct {
 Principal, DeviceID, Environment, ScriptID, ReleaseHash string
 NativeAuthorized, NativeReleaseVerified bool
}

// LoadIdentityPolicy is called per request, not cached. The configured file
// must reside in an operator-controlled read-only deployment mount.
func LoadIdentityPolicy(path string) (IdentityPolicy,error) {
 var p IdentityPolicy
 if !filepath.IsAbs(path) {return p,errors.New("policy path must be absolute")}
 info,err:=os.Lstat(path)
 if err!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0022!=0||info.Size()>MaxPolicyBytes{return p,errors.New("invalid policy file")}
 f,err:=os.Open(path);if err!=nil{return p,err};defer f.Close()
 data,err:=io.ReadAll(io.LimitReader(f,MaxPolicyBytes+1))
 if err!=nil||len(data)>MaxPolicyBytes{return p,errors.New("policy size or read error")}
 dec:=json.NewDecoder(strings.NewReader(string(data)));dec.DisallowUnknownFields()
 if err=dec.Decode(&p);err!=nil{return p,errors.New("invalid policy JSON")}
 var extra any
 if dec.Decode(&extra)!=io.EOF{return p,errors.New("trailing policy JSON")}
 if len(p.Grants)>128{return p,errors.New("too many grants")}
 seen:=map[string]bool{}
 for _,g:=range p.Grants {
  if g.ID==""||seen[g.ID]||g.Principal==""||g.DeviceID==""||g.ScriptID==""||!validHash(g.ReleaseHash)||g.ExpiresAt.IsZero()||len(g.Operations)!=1||!g.Operations[ObserveIdentity]||(g.Environment!="lab"&&g.Environment!="development"){
   return p,errors.New("invalid identity grant")
  }
  seen[g.ID]=true
 }
 return p,nil
}

func validHash(h string)bool{
 b,e:=hex.DecodeString(h)
 return len(h)==64&&len(b)==32&&e==nil&&h==strings.ToLower(h)
}

func EvaluateIdentity(p IdentityPolicy,r IdentityRequest,now time.Time) Decision {
 deny:=func(reason string)Decision{return Decision{Reason:reason}}
 if !r.NativeAuthorized||!r.NativeReleaseVerified{return deny("native_release_and_authorization_required")}
 if r.Principal==""||r.DeviceID==""||r.ScriptID==""||!validHash(r.ReleaseHash){return deny("missing_identity_binding")}
 var match *IdentityGrant
 for i:=range p.Grants {
  g:=&p.Grants[i]
  if g.Principal==r.Principal&&g.DeviceID==r.DeviceID&&g.Environment==r.Environment&&g.ScriptID==r.ScriptID&&g.ReleaseHash==r.ReleaseHash {
   if match!=nil{return deny("ambiguous_identity_grant")}
   match=g
  }
 }
 if match==nil{return deny("no_matching_identity_grant")}
 return Evaluate(match.Grant,Request{Principal:r.Principal,DeviceID:r.DeviceID,Environment:r.Environment,Operation:ObserveIdentity,NativeAuthorized:r.NativeAuthorized,NativeReleaseVerified:r.NativeReleaseVerified},now)
}
