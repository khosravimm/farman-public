package store

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "slices"
 "strings"
 "time"

 "github.com/google/uuid"
)

const simpleL4UsersKey = "farman.l4.simple.users"
const simpleL4DevicePrefix = "farman.l4.simple.device."

type SimpleL4UsersPolicy struct {
 Configured bool `json:"configured"`
 UserIDs []string `json:"user_ids"`
}
type SimpleL4DevicePolicy struct {
 Configured bool `json:"configured"`
 Enabled bool `json:"enabled"`
 Unlimited bool `json:"unlimited"`
 DurationMinutes int `json:"duration_minutes"`
 ExpiresAt *time.Time `json:"expires_at,omitempty"`
}
func validSimpleUserIDs(ids []string)bool{
 if len(ids)>500{return false}
 seen:=map[string]bool{}
 for _,id:=range ids{
  p,e:=uuid.Parse(id)
  if e!=nil||p.String()!=id||seen[id]{return false}
  seen[id]=true
 }
 return true
}
func(s *Store)GetSimpleL4Users(ctx context.Context)(SimpleL4UsersPolicy,error){
 a,e:=s.GetAppSetting(ctx,simpleL4UsersKey)
 if errors.Is(e,ErrNotFound){return SimpleL4UsersPolicy{UserIDs:[]string{}},nil}
 if e!=nil{return SimpleL4UsersPolicy{},e}
 var ids []string
 if json.Unmarshal([]byte(a.Value),&ids)!=nil||!validSimpleUserIDs(ids){return SimpleL4UsersPolicy{},fmt.Errorf("invalid L4 policy")}
 return SimpleL4UsersPolicy{Configured:true,UserIDs:ids},nil
}
func(s *Store)SetSimpleL4Users(ctx context.Context,ids []string,actor string)(SimpleL4UsersPolicy,error){
 if !validSimpleUserIDs(ids)||strings.TrimSpace(actor)==""{return SimpleL4UsersPolicy{},fmt.Errorf("invalid users")}
 ids=append([]string{},ids...);slices.Sort(ids)
 raw,_:=json.Marshal(ids)
 err:=s.InConfigTransaction(ctx,func(tx *Store)error{
  if _,e:=tx.pool.Exec(ctx,"SELECT pg_advisory_xact_lock(hashtext('farman:l4-simple-users'))");e!=nil{return e}
  for _,id:=range ids{
   var active bool
   if e:=tx.pool.QueryRow(ctx,"SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE",id).Scan(&active);e!=nil{return configLockError(e)}
   if !active{return ErrConflict}
  }
  if e:=tx.UpsertAppSetting(ctx,simpleL4UsersKey,string(raw),false);e!=nil{return e}
  principals:=make([]string,0,len(ids));for _,id:=range ids{principals=append(principals,"mcp:"+id)}
  if _,e:=tx.pool.Exec(ctx,"UPDATE farman_l4_grants SET revoked_at=clock_timestamp() WHERE operations ? 'direct_execute' AND revoked_at IS NULL AND NOT(principal=ANY($1::text[]))",principals);e!=nil{return e}
  detail,_:=json.Marshal(map[string]any{"user_ids":ids,"count":len(ids)})
  return tx.AddAudit(ctx,actor,"farman.l4.simple.users.set","global",detail)
 })
 return SimpleL4UsersPolicy{Configured:true,UserIDs:ids},err
}
func(s *Store)GetSimpleL4Device(ctx context.Context,id string)(SimpleL4DevicePolicy,error){
 a,e:=s.GetAppSetting(ctx,simpleL4DevicePrefix+id)
 if errors.Is(e,ErrNotFound){return SimpleL4DevicePolicy{},nil}
 if e!=nil{return SimpleL4DevicePolicy{},e}
 var p SimpleL4DevicePolicy
 if e=json.Unmarshal([]byte(a.Value),&p);e!=nil{return p,e}
 p.Configured=true
 return p,nil
}
func(s *Store)SaveSimpleL4Device(ctx context.Context,id string,p SimpleL4DevicePolicy,actor string)(SimpleL4DevicePolicy,error){
 if _,e:=uuid.Parse(id);e!=nil||actor==""{return p,fmt.Errorf("invalid device")}
 p.Configured=true
 if p.Enabled{
  if p.Unlimited{p.DurationMinutes=0;p.ExpiresAt=nil
  }else if p.DurationMinutes<1||p.DurationMinutes>525600{return p,fmt.Errorf("invalid duration")
  }else{x:=time.Now().UTC().Add(time.Duration(p.DurationMinutes)*time.Minute);p.ExpiresAt=&x}
 }else{p.Unlimited=false;p.DurationMinutes=0;p.ExpiresAt=nil}
 raw,_:=json.Marshal(p)
 err:=s.InConfigTransaction(ctx,func(tx *Store)error{
  var agentID string
  if e:=tx.pool.QueryRow(ctx,"SELECT id::text FROM agents WHERE id=$1 FOR UPDATE",id).Scan(&agentID);e!=nil{return configLockError(e)}
  if e:=tx.UpsertAppSetting(ctx,simpleL4DevicePrefix+id,string(raw),false);e!=nil{return e}
  if _,e:=tx.pool.Exec(ctx,"UPDATE farman_l4_grants SET revoked_at=clock_timestamp() WHERE device_id=$1 AND operations ? 'direct_execute' AND revoked_at IS NULL",id);e!=nil{return e}
  detail,_:=json.Marshal(p)
  return tx.AddAudit(ctx,actor,"farman.l4.simple.device.set",id,detail)
 })
 return p,err
}
// Automatically issue a short-lived exact-scoped dispatch grant while both
// durable owner settings authorize it. Unlimited means the POLICY has no
// expiry; internal one-day grants renew on demand and retain revocation fences.
func(s *Store)MintSimpleL4DirectGrant(ctx context.Context,principal,clientID,deviceID string)(L4GrantRecord,error){
 userID:=strings.TrimPrefix(principal,"mcp:")
 if principal!="mcp:"+userID{return L4GrantRecord{},ErrNotFound}
 for _,id:=range []string{userID,clientID,deviceID}{p,e:=uuid.Parse(id);if e!=nil||p.String()!=id{return L4GrantRecord{},ErrNotFound}}
 var out L4GrantRecord
 err:=s.InConfigTransaction(ctx,func(tx *Store)error{
  if _,e:=tx.pool.Exec(ctx,"SELECT pg_advisory_xact_lock_shared(hashtext('farman:l4-simple-users'))");e!=nil{return e}
  users,e:=tx.GetSimpleL4Users(ctx);if e!=nil{return e}
  if !users.Configured||!slices.Contains(users.UserIDs,userID){return ErrNotFound}
  var agentID string
  if e:=tx.pool.QueryRow(ctx,"SELECT id::text FROM agents WHERE id=$1 FOR UPDATE",deviceID).Scan(&agentID);e!=nil{return configLockError(e)}
  p,e:=tx.GetSimpleL4Device(ctx,deviceID);if e!=nil{return e}
  if !p.Enabled||(!p.Unlimited&&(p.ExpiresAt==nil||!time.Now().Before(*p.ExpiresAt))){return ErrNotFound}
  var active bool
  if e:=tx.pool.QueryRow(ctx,"SELECT disabled_at IS NULL FROM users WHERE id=$1 FOR SHARE",userID).Scan(&active);e!=nil||!active{return ErrNotFound}
  if _,e:=tx.pool.Exec(ctx,"SELECT pg_advisory_xact_lock_shared(hashtext('user-scope:' || $1))",userID);e!=nil{return e}
  allowed,e:=tx.AgentAllowedForUser(ctx,userID,deviceID);if e!=nil||!allowed{return ErrNotFound}
  var status string
  if e:=tx.pool.QueryRow(ctx,"SELECT status FROM oauth_clients WHERE client_id=$1 FOR SHARE",clientID).Scan(&status);e!=nil||status!=OAuthClientApproved{return ErrNotFound}
  env,e:=tx.GetL4Environment(ctx,deviceID)
  if e!=nil{return e}
  if !env.Assigned||env.Stale||!env.L4Enabled||(env.Environment!="lab"&&env.Environment!="development"){return ErrNotFound}
  existing,e:=scanL4Grant(tx.pool.QueryRow(ctx,l4GrantSelect+" WHERE principal=$1 AND device_id=$2 AND client_id=$3 AND environment=$4 AND revoked_at IS NULL AND expires_at>clock_timestamp() AND operations ? 'direct_execute' ORDER BY created_at DESC,id LIMIT 1",principal,deviceID,clientID,env.Environment))
  if e==nil{out=existing;return nil}
  if !errors.Is(e,ErrNotFound){return e}
  expiry:=time.Now().UTC().Add(24*time.Hour)
  if !p.Unlimited&&p.ExpiresAt.Before(expiry){expiry=*p.ExpiresAt}
  if !time.Now().Before(expiry){return ErrNotFound}
  id:=uuid.NewString()
  if _,e:=tx.pool.Exec(ctx,"INSERT INTO farman_l4_grants(id,principal,device_id,client_id,environment,expires_at,operations) VALUES($1,$2,$3,$4,$5,$6,'{\"direct_execute\":true}')",id,principal,deviceID,clientID,env.Environment,expiry);e!=nil{return e}
  detail,_:=json.Marshal(map[string]any{"principal":principal,"device_id":deviceID,"client_id":clientID,"unlimited_policy":p.Unlimited,"expires_at":expiry})
  if e:=tx.AddAudit(ctx,"system:l4-simple-policy","farman.l4.grant.autoissue",id,detail);e!=nil{return e}
  out=L4GrantRecord{ID:id,Principal:principal,DeviceID:deviceID,ClientID:clientID,Environment:env.Environment,ExpiresAt:expiry,Operations:map[string]bool{"direct_execute":true}}
  return nil
 })
 return out,err
}
