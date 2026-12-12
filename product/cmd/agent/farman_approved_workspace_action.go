package main

import (
 "bytes"
 "context"
 "encoding/json"
 "io"
 "os"
 "path/filepath"
 "sync"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
)

var farmanApprovedWorkspaceMu sync.Mutex

func runFarmanWorkspaceAction(ctx context.Context, raw string)(int,string,string){
 if len(raw)>32768{return 2,"","workspace request too large"}
 dec:=json.NewDecoder(bytes.NewReader([]byte(raw)));dec.DisallowUnknownFields()
 var a workspace.Action
 if dec.Decode(&a)!=nil{return 2,"","invalid workspace request"}
 var extra any
 if dec.Decode(&extra)!=io.EOF{return 2,"","invalid workspace request"}
 if err:=workspace.ValidateAction(a);err!=nil{return 2,"",err.Error()}
 // Separate, explicit local opt-in for approved operations. Never accept the
 // root from a request or use the metadata-only root as a fallback.
 root:=os.Getenv("FARMAN_APPROVED_WORKSPACE_ROOT")
 if root==""||!filepath.IsAbs(root)||filepath.Clean(root)==filepath.VolumeName(root)+string(os.PathSeparator){return 1,"","approved workspace not configured"}
 farmanApprovedWorkspaceMu.Lock();defer farmanApprovedWorkspaceMu.Unlock()
 if ctx.Err()!=nil{return 1,"","workspace request cancelled"}
 w,e:=workspace.Open(root);if e!=nil{return 1,"","approved workspace unavailable"};defer w.Close()
 r,e:=w.ApplyAction(a);if e!=nil{return 1,"",e.Error()}
 out,e:=json.Marshal(r);if e!=nil{return 1,"","workspace result unavailable"}
 return 0,string(out),""
}
