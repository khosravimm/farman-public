package ai
import ("strings";"testing";"unicode/utf8";"time";"github.com/p1ngu/rmm/internal/models")
func TestFarmanOutputPages(t *testing.T){
 raw:="API_TOKEN=abcdef123456\n"+strings.Repeat("فارسیé",9000)
 full,_,cut,e:=pageModelOutput(raw,0,0)
 if e!=nil||cut||strings.Contains(full,"abcdef123456")||!strings.Contains(full,"[REDACTED]"){t.Fatal("full sanitized output",cut,e)}
 var b strings.Builder
 for at:=0;at<len(full);{
  v,info,_,e:=pageModelOutput(raw,at,4096);if e!=nil||!utf8.ValidString(v){t.Fatal(e)}
  b.WriteString(v)
  next,ok:=info["next_offset"].(int);if !ok{break};if next<=at{t.Fatal("no progress")};at=next
 }
 if b.String()!=full{t.Fatal("pagination lost content")}
 if _,_,_,e:=pageModelOutput("é",1,1);e==nil{t.Fatal("split rune")}
 if _,_,_,e:=pageModelOutput("abc",4,0);e==nil{t.Fatal("past end")}
 if _,_,_,e:=pageModelOutput("abc",0,-1);e==nil{t.Fatal("negative page")}
 out,e:=jobForModelPageAt(&models.Job{ID:"j",Stdout:raw},time.Now(),0,0,4096)
 if e!=nil||out["truncated"]!=true||out["output_pages"]==nil{t.Fatal(out,e)}
 t.Run("snapshot continuity and coverage",func(t *testing.T){
  j:=&models.Job{ID:"snapshot-job",Status:models.JobRunning,Stdout:"API_TOKEN=abcdef123456\n"+strings.Repeat("فارسیé",1000)}
  now:=time.Now()
  first,e:=jobForModelPageAt(j,now,0,0,100);if e!=nil{t.Fatal(e)}
  pages:=first["output_pages"].(map[string]any)
  snapshot:=pages["output_snapshot_id"].(string)
  at:=pages["stdout"].(map[string]any)["next_offset"].(int)
  second,e:=jobForModelPageCheckedAt(j,now,at,0,200,snapshot);if e!=nil{t.Fatal(e)}
  if second["output_pages"].(map[string]any)["output_snapshot_id"]!=snapshot||second["output_coverage"].(map[string]any)["snapshot_checked"]!=true{t.Fatal("snapshot not stable across page size")}
  j.Stdout=strings.Replace(j.Stdout,"abcdef123456","abcdef999999",1)
  if _,e:=jobForModelPageCheckedAt(j,now,at,0,200,snapshot);e!=nil{t.Fatal("redacted secret must not affect snapshot",e)}
  j.Stdout+=" changed"
  if _,e:=jobForModelPageCheckedAt(j,now,at,0,200,snapshot);e==nil{t.Fatal("changed snapshot accepted")}
  j.Stdout="result…(truncated)";j.Status=models.JobCompleted
  out,e:=jobForModelPageAt(j,now,0,0,0);if e!=nil{t.Fatal(e)}
  coverage:=out["output_coverage"].(map[string]any)
  if coverage["terminal_status_observed"]!=true||coverage["capture_truncation_marker_present"]!=true||out["truncated"]!=true{t.Fatal(coverage)}
  j.Stdout=strings.Repeat("x",maxRedactionInput+1)
  out,e=jobForModelPageAt(j,now,0,0,0);if e!=nil||out["output_coverage"].(map[string]any)["sanitizer_omitted_data"]!=true{t.Fatal(out,e)}
  j.Stdout="";j.Stderr="";j.Status=models.JobRunning
  out,e=jobForModelPageAt(j,now,0,0,0);if e!=nil||out["output_pages"]==nil||out["output_coverage"].(map[string]any)["terminal_status_observed"]!=false||out["device_output"]!=nil{t.Fatal(out,e)}
 })
}

func TestFarmanOutputPagePolicy(t *testing.T){
 for _,tc:=range []struct{cap,ask,want int}{{4096,0,4096},{4096,8192,4096},{4096,1024,1024},{0,0,0},{0,8192,8192}}{
  got,e:=resolveOutputPageSize(tc.cap,&tc.ask);if e!=nil||got!=tc.want{t.Fatal(tc,got,e)}
 }
 if got,e:=resolveOutputPageSize(4096,nil);e!=nil||got!=4096{t.Fatal(got,e)}
 bad:=-1;if _,e:=resolveOutputPageSize(4096,&bad);e==nil{t.Fatal("negative size")}
 if _,_,_,e:=pageModelOutput("é",0,1);e==nil{t.Fatal("page exceeded byte cap")}
}
