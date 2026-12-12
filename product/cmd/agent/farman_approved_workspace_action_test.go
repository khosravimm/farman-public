package main
import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"
 workspace "github.com/p1ngu/rmm/internal/farmanworkspace"
)
func TestFarmanApprovedWorkspaceAgent(t *testing.T){
 root:=t.TempDir()
 t.Setenv("FARMAN_FILE_WORKSPACE_ROOT",root)
 t.Setenv("FARMAN_APPROVED_WORKSPACE_ROOT","")
 raw,_:=json.Marshal(workspace.Action{Operation:"create_text",Path:"fixture.txt",Text:"synthetic"})
 if code,_,_:=runFarmanWorkspaceAction(context.Background(),string(raw));code==0{t.Fatal("metadata root became writable")}
 if _,e:=os.Stat(filepath.Join(root,"fixture.txt"));!os.IsNotExist(e){t.Fatal("unexpected mutation")}
 t.Setenv("FARMAN_APPROVED_WORKSPACE_ROOT",root)
 code,out,err:=runFarmanWorkspaceAction(context.Background(),string(raw))
 if code!=0{t.Fatalf("create: %s",err)}
 var r workspace.ActionResult;if json.Unmarshal([]byte(out),&r)!=nil||r.SHA256==""{t.Fatal("invalid result")}
 b,e:=os.ReadFile(filepath.Join(root,"fixture.txt"));if e!=nil||string(b)!="synthetic"{t.Fatal("readback mismatch")}
 if code,_,_:=runFarmanWorkspaceAction(context.Background(),string(raw));code==0{t.Fatal("overwrote file")}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if code,_,_:=runFarmanWorkspaceAction(ctx,`{"operation":"mkdir","path":"cancelled"}`);code==0{t.Fatal("ignored cancellation")}
 for _,bad:=range []string{`{"operation":"read_text","path":"../outside"}`,`{"operation":"mkdir","path":"new","root":"/"}`,`{"operation":"mkdir","path":"new"} {}`}{
  if code,_,_:=runFarmanWorkspaceAction(context.Background(),bad);code==0{t.Fatal("invalid request accepted")}
 }
}
