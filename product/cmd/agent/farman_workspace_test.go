package main

import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestFarmanWorkspaceQuery(t *testing.T) {
 t.Setenv("FARMAN_FILE_WORKSPACE_ROOT","")
 query:=func(raw string)(int,string,string){return deviceQuery(context.Background(),raw)}
 if code,_,_:=query(`{"query":"workspace_files"}`);code==0 {t.Fatal("disabled query ran")}
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"synthetic.txt"),[]byte("NEVER_RETURN_CONTENT"),0600);err!=nil {t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(root,"sub"),0700);err!=nil {t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"sub","nested.txt"),[]byte("PRIVATE_FIXTURE"),0600);err!=nil {t.Fatal(err)}
 t.Setenv("FARMAN_FILE_WORKSPACE_ROOT",root)
 code,out,err:=query(`{"query":"workspace_files","params":{"limit":"32"}}`)
 if code!=0 || !json.Valid([]byte(out)) || !strings.Contains(out,"synthetic.txt") || strings.Contains(out,"NEVER_RETURN_CONTENT"){t.Fatalf("query: %d %s %s",code,out,err)}
 code,out,err=query(`{"query":"workspace_files","params":{"path":"sub","limit":"1"}}`)
 if code!=0 || !json.Valid([]byte(out)) || !strings.Contains(out,"nested.txt") || strings.Contains(out,"PRIVATE_FIXTURE"){t.Fatalf("nested query: %d %s %s",code,out,err)}
 for _,raw:=range []string{`{"query":"workspace_files","params":{"path":".."}}`,`{"query":"workspace_files","params":{"path":"sub/../sub"}}`,`{"query":"workspace_files","params":{"path":"/etc"}}`,`{"query":"workspace_files","params":{"path":"C:/Windows"}}`,`{"query":"workspace_files","params":{"path":"sub "}}`,`{"query":"workspace_files","params":{"path":"synthetic.txt"}}`,`{"query":"workspace_files","params":{"limit":"33"}}`}{
  if code,_,_:=query(raw);code==0{t.Fatal("invalid request accepted")}
 }
}
