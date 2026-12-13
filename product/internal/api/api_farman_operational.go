package api

import(
 "encoding/json"
 "io"
 "net/http"

 "github.com/go-chi/chi/v5"
 "github.com/google/uuid"
 "github.com/p1ngu/rmm/internal/models"
 "github.com/p1ngu/rmm/internal/settings"
 "github.com/p1ngu/rmm/internal/store"
)

func(s *Server) canManageFarmanOperational(r *http.Request)bool{
 _,err:=uuid.Parse(actorOf(r));return err==nil&&s.scopeUserID(r)==""&&roleOf(r)==models.RoleAdmin
}
func(s *Server) farmanOperationalTarget(w http.ResponseWriter,r *http.Request)(string,string,bool){
 w.Header().Set("Cache-Control","no-store")
 if !s.canManageFarmanOperational(r){
  writeErr(w,http.StatusForbidden,"native administrator session required");return "","",false
 }
 kind,id:=chi.URLParam(r,"kind"),chi.URLParam(r,"id")
 if uid,err:=uuid.Parse(id);err!=nil||uid.String()!=id{writeErr(w,http.StatusBadRequest,"invalid target id");return "","",false}
 switch kind{
 case "device":
  if _,err:=s.store.GetAgent(r.Context(),id);err!=nil{writeErr(w,http.StatusNotFound,"device not found");return "","",false}
 case "group":
  if _,err:=s.store.GetGroup(r.Context(),id);err!=nil{writeErr(w,http.StatusNotFound,"group not found");return "","",false}
 default:writeErr(w,http.StatusBadRequest,"target must be device or group");return "","",false
 }
 return kind,id,true
}
func(s *Server) getFarmanOperational(w http.ResponseWriter,r *http.Request){
 kind,id,ok:=s.farmanOperationalTarget(w,r);if !ok{return}
 var p *settings.FarmanOperationalLimits
 var err error
 effective:=settings.FarmanResolvedOperational{Limits:settings.FarmanOperationalDefaults(s.cfg),Source:"default"}
 if kind=="device"{
  effective,err=settings.FarmanOperationalForDevice(r.Context(),s.store,s.cfg,&models.Agent{ID:id})
  if err!=nil{writeErr(w,http.StatusInternalServerError,"operational settings unavailable");return}
  // Derive the explicit override from the same snapshot as the effective
  // policy. A second read could show a different policy during an update.
  if effective.Source=="device"{p=&effective.Limits}
 }else{
  p,err=settings.FarmanOperationalTarget(r.Context(),s.store,kind,id)
  if err!=nil{writeErr(w,http.StatusInternalServerError,"operational settings unavailable");return}
  if p!=nil{effective=settings.FarmanResolvedOperational{Limits:*p,Source:"group",SourceID:id}}
 }
 out:=map[string]any{"kind":kind,"id":id,"override":p,"effective":effective}
 if kind=="group"{
  total,overrides,err:=s.store.FarmanOperationalGroupImpact(r.Context(),id)
  if err!=nil{writeErr(w,http.StatusInternalServerError,"group impact unavailable");return}
  out["impact"]=map[string]int{"total_devices":total,"device_overrides":overrides,"inheriting_devices":total-overrides}
 }
 writeJSON(w,http.StatusOK,out)
}
func(s *Server) updateFarmanOperational(w http.ResponseWriter,r *http.Request){
 kind,id,ok:=s.farmanOperationalTarget(w,r);if !ok{return}
 var in settings.FarmanOperationalInput
 dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
 if err:=dec.Decode(&in);err!=nil{writeErr(w,http.StatusBadRequest,"invalid operational limits");return}
 var extra any
 if dec.Decode(&extra)!=io.EOF{writeErr(w,http.StatusBadRequest,"invalid operational limits");return}
 p,err:=in.Limits();if err!=nil{writeErr(w,http.StatusBadRequest,err.Error());return}
 raw,_:=json.Marshal(p);key:=settings.FarmanOperationalTargetKey(kind,id)
 err=s.store.InConfigTransaction(r.Context(),func(tx *store.Store)error{
  if err:=tx.UpsertAppSetting(r.Context(),key,string(raw),false);err!=nil{return err}
  return tx.AddAudit(r.Context(),actorOf(r),"config.farman_operational",key,raw)
 })
 if err!=nil{writeErr(w,http.StatusInternalServerError,"operational limits were not saved");return}
 s.getFarmanOperational(w,r)
}
func(s *Server) deleteFarmanOperational(w http.ResponseWriter,r *http.Request){
 kind,id,ok:=s.farmanOperationalTarget(w,r);if !ok{return}
 key:=settings.FarmanOperationalTargetKey(kind,id)
 err:=s.store.InConfigTransaction(r.Context(),func(tx *store.Store)error{
  if err:=tx.DeleteAppSetting(r.Context(),key);err!=nil{return err}
  return tx.AddAudit(r.Context(),actorOf(r),"config.farman_operational.inherit",key,[]byte("{}"))
 })
 if err!=nil{writeErr(w,http.StatusInternalServerError,"operational limits were not removed");return}
 s.getFarmanOperational(w,r)
}
