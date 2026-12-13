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
}
