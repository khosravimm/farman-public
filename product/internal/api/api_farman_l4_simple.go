package api

import (
 "context"
 "encoding/json"
 "io"
 "net/http"
 "time"

 "github.com/go-chi/chi/v5"
 "github.com/google/uuid"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/store"
)

// This API requires the actual native administrator session and never
// accepts MCP/API-token traffic for delegation changes.
func(s *Server)simpleL4Owner(w http.ResponseWriter,r *http.Request)bool{
 actor:=actorOf(r)
 if _,e:=uuid.Parse(actor);e!=nil||s.scopeUserID(r)!=""||roleOf(r)!=models.RoleAdmin{
  writeErr(w,http.StatusForbidden,"native administrator session required")
  return false
 }
 return true
}
func(s *Server)getSimpleL4Users(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 if !s.simpleL4Owner(w,r){return}
 p,e:=s.store.GetSimpleL4Users(r.Context())
 if e!=nil{writeErr(w,http.StatusInternalServerError,"L4 users unavailable");return}
 writeJSON(w,http.StatusOK,p)
}
func(s *Server)putSimpleL4Users(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 if !s.simpleL4Owner(w,r){return}
 var in struct{UserIDs []string `json:"user_ids"`}
 dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,32768));dec.DisallowUnknownFields()
 if dec.Decode(&in)!=nil{writeErr(w,http.StatusBadRequest,"invalid L4 user selection");return}
 var trailing any
 if dec.Decode(&trailing)!=io.EOF||in.UserIDs==nil{writeErr(w,http.StatusBadRequest,"invalid L4 user selection");return}
 ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
 out,e:=s.store.SetSimpleL4Users(ctx,in.UserIDs,actorOf(r))
 if e!=nil{writeErr(w,httpStatusFor(e),"L4 user selection failed");return}
 writeJSON(w,http.StatusOK,out)
}
func(s *Server)getSimpleL4Device(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 if !s.simpleL4Owner(w,r){return}
 id:=chi.URLParam(r,"id");if !s.requireAgent(w,r,id){return}
 p,e:=s.store.GetSimpleL4Device(r.Context(),id)
 if e!=nil{writeErr(w,http.StatusInternalServerError,"L4 device policy unavailable");return}
 env,e:=s.store.GetL4Environment(r.Context(),id)
 if e!=nil{writeErr(w,http.StatusInternalServerError,"L4 device environment unavailable");return}
 writeJSON(w,http.StatusOK,map[string]any{"policy":p,"environment":env})
}
func(s *Server)putSimpleL4Device(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store")
 if !s.simpleL4Owner(w,r){return}
 id:=chi.URLParam(r,"id");if !s.requireAgent(w,r,id){return}
 var in struct{
  Enabled *bool `json:"enabled"`
  Unlimited bool `json:"unlimited"`
  DurationMinutes int `json:"duration_minutes"`
 }
 dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
 if dec.Decode(&in)!=nil||in.Enabled==nil{writeErr(w,http.StatusBadRequest,"invalid L4 device settings");return}
 var trailing any
 if dec.Decode(&trailing)!=io.EOF||(*in.Enabled&&!in.Unlimited&&(in.DurationMinutes<1||in.DurationMinutes>525600)){
  writeErr(w,http.StatusBadRequest,"invalid L4 device duration");return
 }
 ctx,cancel:=context.WithTimeout(r.Context(),25*time.Second);defer cancel()
 actor:=actorOf(r)
 env,e:=s.store.GetL4Environment(ctx,id)
 if e!=nil{writeErr(w,httpStatusFor(e),"L4 device not found");return}
 if *in.Enabled{
  // Selecting L4 on the device is the single native owner classification.
  // Keep an already valid lab/development assignment; otherwise classify
  // explicitly as development. No separate environment dialog is needed.
  if !env.Assigned||env.Stale||(env.Environment!="lab"&&env.Environment!="development"){
   if _,e=s.store.SetL4Environment(ctx,id,"development",actor);e!=nil{
    writeErr(w,httpStatusFor(e),"L4 environment activation failed");return
   }
  }
  if _,e=s.store.SetL4Enabled(ctx,id,true,actor);e!=nil{
   writeErr(w,httpStatusFor(e),"L4 device activation failed");return
  }
 }else{
  if _,e=s.store.SetL4Enabled(ctx,id,false,actor);e!=nil{
   writeErr(w,httpStatusFor(e),"L4 device deactivation failed");return
  }
 }
 p,e:=s.store.SaveSimpleL4Device(ctx,id,store.SimpleL4DevicePolicy{
  Enabled:*in.Enabled,Unlimited:in.Unlimited,DurationMinutes:in.DurationMinutes,
 },actor)
 if e!=nil{writeErr(w,httpStatusFor(e),"L4 device policy update failed");return}
 env,e=s.store.GetL4Environment(ctx,id)
 if e!=nil{writeErr(w,http.StatusInternalServerError,"L4 device state unavailable");return}
 writeJSON(w,http.StatusOK,map[string]any{"policy":p,"environment":env})
}
