package api

import (
    "encoding/json"
    "io"
    "net/http"
    "context"
    "time"

    "github.com/go-chi/chi/v5"
    "github.com/google/uuid"
    "github.com/p1ngu/rmm/internal/models"
)

func (s *Server) getFarmanL4Environment(w http.ResponseWriter,r *http.Request) {
    w.Header().Set("Cache-Control","no-store")
    if s.scopeUserID(r)!="" {writeErr(w,http.StatusForbidden,"scoped administration denied");return}
    id:=chi.URLParam(r,"id")
    if !s.requireAgent(w,r,id){return}
    out,err:=s.store.GetL4Environment(r.Context(),id)
    if err!=nil{writeErr(w,http.StatusInternalServerError,"environment unavailable");return}
    writeJSON(w,http.StatusOK,out)
}

func (s *Server) setFarmanL4Environment(w http.ResponseWriter,r *http.Request) {
    w.Header().Set("Cache-Control","no-store")
    actor:=actorOf(r)
    // API credentials and MCP cannot assign their own environment. Only the
    // native authenticated administrator console/session may classify devices.
    if _,err:=uuid.Parse(actor); s.scopeUserID(r)!="" || err!=nil {
        writeErr(w,http.StatusForbidden,"native administrator identity required");return
    }
    id:=chi.URLParam(r,"id")
    if !s.requireAgent(w,r,id){return}
    var in struct{ Environment string `json:"environment"` }
    dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
    if err:=dec.Decode(&in);err!=nil{writeErr(w,http.StatusBadRequest,"invalid environment");return}
    var extra any
    if dec.Decode(&extra)!=io.EOF || (in.Environment!="restricted"&&in.Environment!="lab"&&in.Environment!="development"){
        writeErr(w,http.StatusBadRequest,"invalid environment");return
    }
    ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
    out,err:=s.store.SetL4Environment(ctx,id,in.Environment,actor)
    if err!=nil{writeErr(w,httpStatusFor(err),"environment assignment failed");return}
    writeJSON(w,http.StatusOK,out)
}

 // Only a native, unscoped administrator can change the per-device L4 gate.
func (s *Server) setFarmanL4Enabled(w http.ResponseWriter,r *http.Request) {
    w.Header().Set("Cache-Control","no-store")
    actor:=actorOf(r)
    if _,err:=uuid.Parse(actor);err!=nil||s.scopeUserID(r)!=""||roleOf(r)!=models.RoleAdmin {
        writeErr(w,http.StatusForbidden,"native administrator session required");return
    }
    id:=chi.URLParam(r,"id")
    if !s.requireAgent(w,r,id){return}
    var in struct{ Enabled *bool `json:"l4_enabled"` }
    dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
    if err:=dec.Decode(&in);err!=nil||in.Enabled==nil{writeErr(w,http.StatusBadRequest,"invalid L4 switch");return}
    var extra any
    if dec.Decode(&extra)!=io.EOF{writeErr(w,http.StatusBadRequest,"invalid L4 switch");return}
    ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
    out,err:=s.store.SetL4Enabled(ctx,id,*in.Enabled,actor)
    if err!=nil{writeErr(w,httpStatusFor(err),"L4 switch update failed");return}
    writeJSON(w,http.StatusOK,out)
}
