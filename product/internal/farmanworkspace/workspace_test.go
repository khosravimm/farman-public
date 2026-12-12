package fileworkspace

import (
 "os"
 "path/filepath"
 "testing"
)

func TestWorkspaceList(t *testing.T) {
 base:=t.TempDir()
 root:=filepath.Join(base,"allowed")
 if err:=os.Mkdir(root,0700);err!=nil {t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"example.txt"),[]byte("fixture"),0600);err!=nil {t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(root,"sub"),0700);err!=nil {t.Fatal(err)}
 w,err:=Open(root);if err!=nil {t.Fatal(err)};defer w.Close()
 rows,more,err:=w.List(".",1);if err!=nil || len(rows)!=1 || !more {t.Fatalf("bounded list: %v %v %v",rows,more,err)}
 rows,more,err=w.List(".",128);if err!=nil || len(rows)!=2 || more {t.Fatalf("list: %v %v %v",rows,more,err)}
 for _,p:=range []string{"..","../outside","/etc","C:/Windows","a:b","a\\b","//server/share","a/../b",""} {
  if _,_,err:=w.List(p,10);err==nil {t.Errorf("accepted invalid path %q",p)}
 }
 for _,n:=range []int{0,-1,129} {if _,_,err:=w.List(".",n);err==nil {t.Errorf("accepted limit %d",n)}}
 if _,_,err:=w.List("example.txt",1);err==nil {t.Error("listed regular file")}
 if _,err:=Open("");err==nil {t.Error("empty configuration opened workspace")}
}

func TestWorkspaceOutsideSymlink(t *testing.T) {
 root:=t.TempDir(); outside:=t.TempDir()
 if err:=os.Symlink(outside,filepath.Join(root,"escape"));err!=nil {t.Skipf("symlink unavailable: %v",err)}
 w,err:=Open(root);if err!=nil {t.Fatal(err)};defer w.Close()
 if _,_,err:=w.List("escape",10);err==nil {t.Fatal("escaped root")}
 rows,_,err:=w.List(".",10);if err!=nil || len(rows)!=1 || rows[0].Kind!="symlink" {t.Fatalf("link metadata: %v %v",rows,err)}
}
