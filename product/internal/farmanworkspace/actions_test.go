package fileworkspace

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestApprovedWorkspaceActionsLifecycle(t *testing.T){
 w,e:=Open(t.TempDir());if e!=nil{t.Fatal(e)};defer w.Close()
 call:=func(a Action)ActionResult{t.Helper();r,e:=w.ApplyAction(a);if e!=nil{t.Fatalf("%s: %v",a.Operation,e)};return r}
 call(Action{Operation:"mkdir",Path:"docs"})
 r:=call(Action{Operation:"create_text",Path:"docs/test.txt",Text:"synthetic fixture"})
 if r.Bytes!=17||!validSHA(r.SHA256){t.Fatalf("result: %+v",r)}
 h:=r.SHA256
 got:=call(Action{Operation:"read_text",Path:"docs/test.txt"});if got.Text==nil||*got.Text!="synthetic fixture"||got.SHA256!=h{t.Fatal("readback")}
 call(Action{Operation:"copy_file",Path:"docs/test.txt",Destination:"docs/copy.txt",ExpectedSHA256:h})
 got=call(Action{Operation:"read_text",Path:"docs/copy.txt"});if got.SHA256!=h{t.Fatal("copy hash")}
 for _,a:=range []Action{
 {Operation:"create_text",Path:"docs/test.txt",Text:"overwrite"},
 {Operation:"copy_file",Path:"docs/test.txt",Destination:"docs/copy.txt",ExpectedSHA256:h},
 {Operation:"remove_file",Path:"docs/test.txt",ExpectedSHA256:strings.Repeat("0",64)},
 {Operation:"remove_empty_dir",Path:"docs"},
 }{if _,e:=w.ApplyAction(a);e==nil{t.Fatalf("unsafe action accepted: %s",a.Operation)}}
 call(Action{Operation:"remove_file",Path:"docs/copy.txt",ExpectedSHA256:h})
 call(Action{Operation:"remove_file",Path:"docs/test.txt",ExpectedSHA256:h})
 call(Action{Operation:"remove_empty_dir",Path:"docs"})
 rows,_,e:=w.List(".",20);if e!=nil||len(rows)!=0{t.Fatal("cleanup")}
}
func TestApprovedWorkspaceActionsBoundsAndEscapes(t *testing.T){
 root:=t.TempDir();outside:=t.TempDir()
 w,e:=Open(root);if e!=nil{t.Fatal(e)};defer w.Close()
 for _,p:=range []string{".","..","../escape","/etc","C:/Windows","a\\\\b","NUL.txt","folder/COM1","a ","a.","a:b","a//b",""}{
  if e:=ValidateAction(Action{Operation:"read_text",Path:p});e==nil{t.Errorf("invalid path accepted %q",p)}
 }
 for _,a:=range []Action{
 {Operation:"unknown",Path:"a"},
 {Operation:"create_text",Path:"a",Text:strings.Repeat("x",MaxActionText+1)},
 {Operation:"create_text",Path:"a",Text:"\x00"},
 {Operation:"copy_file",Path:"a",Destination:"b"},
 {Operation:"remove_file",Path:"a"},
 }{if e:=ValidateAction(a);e==nil{t.Errorf("invalid fields accepted %s",a.Operation)}}
 if e:=os.WriteFile(filepath.Join(root,"large.txt"),[]byte(strings.Repeat("x",MaxActionText+1)),0600);e!=nil{t.Fatal(e)}
 if _,e:=w.ApplyAction(Action{Operation:"read_text",Path:"large.txt"});e==nil{t.Fatal("oversized read accepted")}
 if e:=os.WriteFile(filepath.Join(outside,"fixture.txt"),[]byte("synthetic outside"),0600);e!=nil{t.Fatal(e)}
 if e:=os.Symlink(outside,filepath.Join(root,"escape"));e!=nil{t.Logf("symlink unavailable: %v",e);return}
 for _,a:=range []Action{
 {Operation:"read_text",Path:"escape/fixture.txt"},
 {Operation:"create_text",Path:"escape/new.txt",Text:"synthetic"},
 {Operation:"mkdir",Path:"escape/newdir"},
 }{if _,e:=w.ApplyAction(a);e==nil{t.Errorf("escape accepted %s",a.Operation)}}
 if _,e:=os.Stat(filepath.Join(outside,"new.txt"));!os.IsNotExist(e){t.Fatal("outside mutation")}
}
