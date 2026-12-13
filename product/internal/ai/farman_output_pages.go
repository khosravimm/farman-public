package ai

import (
 "fmt"
 "unicode/utf8"
 "github.com/p1ngu/rmm/internal/models"
)

// Sanitize the complete stored result before slicing any page.
func pageModelOutput(raw string,offset,limit int)(string,map[string]any,bool,error){
 if limit<0||limit>maxRedactionInput||offset<0{return "",nil,false,fmt.Errorf("invalid output page arguments")}
 omitted:=false
 sanitized:=redactModelText(raw,0,&omitted)
 if offset>len(sanitized)||(offset<len(sanitized)&&!utf8.RuneStart(sanitized[offset])){return "",nil,false,fmt.Errorf("invalid UTF-8 output offset")}
 end:=len(sanitized)
 if limit>0&&end-offset>limit{
  end=offset+limit
  for end>offset&&!utf8.RuneStart(sanitized[end]){end--}
  if end==offset{_,n:=utf8.DecodeRuneInString(sanitized[offset:]);end=offset+n}
 }
 info:=map[string]any{"offset":offset,"returned_bytes":end-offset,"available_bytes":len(sanitized),"has_more":end<len(sanitized),"sanitizer_omitted_data":omitted}
 if end<len(sanitized){info["next_offset"]=end}
 return sanitized[offset:end],info,omitted||end<len(sanitized),nil
}
func addPagedJobOutput(out map[string]any,j *models.Job,stdoutOffset,stderrOffset,pageBytes int)error{
 stdout,sp,sc,err:=pageModelOutput(j.Stdout,stdoutOffset,pageBytes);if err!=nil{return err}
 stderr,ep,ec,err:=pageModelOutput(j.Stderr,stderrOffset,pageBytes);if err!=nil{return err}
 if stdout!=""||stderr!=""||stdoutOffset>0||stderrOffset>0{
  out["device_output"]=map[string]any{"stdout":stdout,"stderr":stderr}
  out["note"]=untrustedNote
  out["output_pages"]=map[string]any{"stdout":sp,"stderr":ep,"page_bytes":pageBytes,"offset_unit":"sanitized UTF-8 bytes"}
 }
 if sc||ec{out["truncated"]=true}
 return nil
}
