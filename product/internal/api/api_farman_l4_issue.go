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
)

func (s *Server) issueFarmanL4IdentityGrant(w http.ResponseWriter,r *http.Request) {
    w.Header().Set("Cache-Control","no-store")
    actor:=actorOf(r)
    // Only the native administrator role with an authenticated user session.
    // Static admin credentials, API credentials, MCP and scoped admins cannot issue.
    if _,err:=uuid.Parse(actor);err!=nil||s.scopeUserID(r)!=""||roleOf(r)!=models.RoleAdmin {
        writeErr(w,http.StatusForbidden,"native administrator session required");return
    }
    id:=chi.URLParam(r,"id")
    if !s.requireAgent(w,r,id){return}
    var in struct{UserID string `json:"user_id"`; TTLMinutes int `json:"ttl_minutes"`}
    dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
    if err:=dec.Decode(&in);err!=nil{writeErr(w,http.StatusBadRequest,"invalid identity grant");return}
    var extra any
    uid,err:=uuid.Parse(in.UserID)
    if dec.Decode(&extra)!=io.EOF||err!=nil||uid.String()!=in.UserID||in.TTLMinutes<1||in.TTLMinutes>1440{
        writeErr(w,http.StatusBadRequest,"invalid identity grant");return
    }
    if uid.String()==actor{writeErr(w,http.StatusForbidden,"self grant denied");return}
    ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
    grant,err:=s.store.IssueL4IdentityGrant(ctx,id,in.UserID,actor,in.TTLMinutes)
    if err!=nil{writeErr(w,httpStatusFor(err),"identity grant issuance failed");return}
    writeJSON(w,http.StatusCreated,grant)
}

func (s *Server) issueFarmanL4RoutineGrant(w http.ResponseWriter,r *http.Request) {
    w.Header().Set("Cache-Control","no-store")
    actor:=actorOf(r)
    if _,err:=uuid.Parse(actor);err!=nil||s.scopeUserID(r)!=""||roleOf(r)!=models.RoleAdmin {
        writeErr(w,http.StatusForbidden,"native administrator session required");return
    }
    id:=chi.URLParam(r,"id")
    if !s.requireAgent(w,r,id){return}
    var in struct{UserID string `json:"user_id"`; ScriptID string `json:"script_id"`; TTLMinutes int `json:"ttl_minutes"`}
    dec:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));dec.DisallowUnknownFields()
    if err:=dec.Decode(&in);err!=nil{writeErr(w,http.StatusBadRequest,"invalid routine grant");return}
    var extra any
    uid,e1:=uuid.Parse(in.UserID);sid,e2:=uuid.Parse(in.ScriptID)
    if dec.Decode(&extra)!=io.EOF||e1!=nil||e2!=nil||uid.String()!=in.UserID||sid.String()!=in.ScriptID||in.TTLMinutes<1||in.TTLMinutes>1440 {
        writeErr(w,http.StatusBadRequest,"invalid routine grant");return
    }
    if uid.String()==actor{writeErr(w,http.StatusForbidden,"self grant denied");return}
    ctx,cancel:=context.WithTimeout(r.Context(),20*time.Second);defer cancel()
    grant,err:=s.store.IssueL4ReleasedRoutineGrant(ctx,id,in.UserID,in.ScriptID,actor,in.TTLMinutes)
    if err!=nil{writeErr(w,httpStatusFor(err),"routine grant issuance failed");return}
    writeJSON(w,http.StatusCreated,grant)
}
